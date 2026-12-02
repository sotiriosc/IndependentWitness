"""Evaluate synthetic transfers against independently initialized account state."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from types import MappingProxyType
from typing import Iterable, Mapping

from independent_witness import canonical_json, read_only, unique_object
from input_validation import (
    Source, SourceRegistry, ValidationResult, claim_digest, encode_claim, hex_digest, identifier,
    parse_claim, validate_event,
)


VERSION = 1
DOMAIN = b"IndependentWitness/state-validation/v1/"
CORROBORATED = "corroborated_under_configured_assumptions"
SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE initial_state (payload BLOB NOT NULL, commitment TEXT NOT NULL);
CREATE TABLE transitions (
    sequence INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    payload BLOB NOT NULL,
    commitment TEXT NOT NULL
);
"""


class StateIntegrityError(ValueError):
    """The retained state or independently supplied reference cannot be verified."""


class TransferRejected(ValueError):
    """An otherwise corroborated bundle failed state validation."""


def commitment(purpose: bytes, payload: bytes) -> str:
    return sha256(DOMAIN + purpose + b"\0" + payload).hexdigest()


@dataclass(frozen=True)
class Account:
    account_id: str
    currency: str
    balance: int
    sender_source: str
    receiver_source: str

    def __post_init__(self):
        if not all(identifier(value) for value in
                   (self.account_id, self.sender_source, self.receiver_source)):
            raise ValueError("invalid initial account or source identity")
        if not isinstance(self.currency, str) or not re.fullmatch(r"[A-Z]{3}", self.currency):
            raise ValueError("invalid initial account currency")
        if type(self.balance) is not int or self.balance < 0:
            raise ValueError("initial balance must be nonnegative integer cents")


@dataclass(frozen=True)
class InitialState:
    accounts: tuple[Account, ...]
    settlement_sources: tuple[str, ...]

    def __post_init__(self):
        if (not isinstance(self.accounts, tuple) or len(self.accounts) < 2
                or not all(isinstance(account, Account) for account in self.accounts)
                or len({account.account_id for account in self.accounts}) != len(self.accounts)):
            raise ValueError("initial state requires at least two distinct accounts")
        sources = self.settlement_sources
        if (not isinstance(sources, tuple) or not sources or not all(map(identifier, sources))
                or len(set(sources)) != len(sources)):
            raise ValueError("initial state requires distinct authorized settlement sources")

    def payload(self) -> bytes:
        return canonical_json({
            "version": VERSION,
            "accounts": [asdict(account) for account in sorted(self.accounts, key=lambda a: a.account_id)],
            "settlement_sources": sorted(self.settlement_sources),
        })

    @property
    def digest(self) -> str:
        return commitment(b"initial", self.payload())

    @classmethod
    def read(cls, raw: bytes) -> "InitialState":
        value = read_object(raw)
        try:
            initial = cls(tuple(Account(**account) for account in value["accounts"]),
                          tuple(value["settlement_sources"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise StateIntegrityError("invalid initial account configuration") from exc
        if raw != initial.payload():
            raise StateIntegrityError("noncanonical initial account configuration")
        return initial


@dataclass(frozen=True)
class StateReference:
    sequence: int
    commitment: str

    def __post_init__(self):
        if type(self.sequence) is not int or self.sequence < 0 or not hex_digest(self.commitment):
            raise ValueError("invalid state reference")


@dataclass(frozen=True)
class AcceptedState:
    reference: StateReference
    balances: Mapping[str, int]


@dataclass(frozen=True)
class TransferResult:
    status: str
    isolated_classification: str
    reason: str
    reference: StateReference | None = None


@dataclass(frozen=True)
class TransferEvaluation:
    decision: TransferResult
    evidence: str | None = None
    balances: dict[str, int] | None = None


def read_object(raw: bytes) -> dict:
    if not isinstance(raw, bytes):
        raise StateIntegrityError("retained state payload must be bytes")
    try:
        value = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as exc:
        raise StateIntegrityError("invalid retained state payload") from exc
    if not isinstance(value, dict) or canonical_json(value) != raw:
        raise StateIntegrityError("noncanonical retained state payload")
    return value


def check_replay(previous: str | None, incoming: str) -> str | None:
    if previous is None:
        return None
    return "exact_replay" if previous == incoming else "conflicting_event_reuse"


def checked_balances(balances: Mapping[str, int], sender: dict, receiver: dict) -> dict[str, int]:
    debit, credit = sender["sender"], sender["receiver"]
    amount = sender["amount_cents"]
    prior_debit, prior_credit = balances[debit], balances[credit]
    if prior_debit < amount:
        raise TransferRejected("insufficient retained funds")
    if (sender["balance_before"], receiver["balance_before"]) != (prior_debit, prior_credit):
        raise TransferRejected("claimed prior balances differ from retained state")
    after_debit, after_credit = prior_debit - amount, prior_credit + amount
    if (sender["balance_after"], receiver["balance_after"]) != (after_debit, after_credit):
        raise TransferRejected("claimed resulting balances differ from calculated state")
    if after_debit + after_credit != prior_debit + prior_credit:
        raise TransferRejected("transfer does not conserve funds")
    return {**balances, debit: after_debit, credit: after_credit}


def validate_assignments(initial: InitialState, registry: SourceRegistry) -> None:
    assignments = [(source, "settlement") for source in initial.settlement_sources]
    for account in initial.accounts:
        assignments.extend(((account.sender_source, "sender"), (account.receiver_source, "receiver")))
    for source_id, role in assignments:
        source = registry.get(source_id)
        if source is None or source.role != role:
            raise ValueError(f"initial source {source_id!r} is not configured for {role}")


def transition_payload(current: StateReference, event: str, evidence: str,
                       balances: Mapping[str, int]) -> tuple[bytes, StateReference]:
    sequence = current.sequence + 1
    payload = canonical_json({
        "version": VERSION, "sequence": sequence, "event_id": event,
        "evidence_commitment": evidence, "previous_commitment": current.commitment,
        "balances": dict(balances),
    })
    return payload, StateReference(sequence, commitment(b"transition", payload))


def evaluate_transfer(event: str, validation: ValidationResult, current: AcceptedState,
                      initial: InitialState, events: Mapping[str, str]) -> TransferEvaluation:
    isolated = validation.classification
    if isolated != CORROBORATED:
        return TransferEvaluation(TransferResult(
            "rejected", isolated, "isolated evidence did not corroborate the transfer"
        ))
    claims = {}
    for finding in validation.inputs:
        if not finding.duplicate:
            claim, _ = parse_claim(finding.original)
            claims[claim["role"]] = claim
    sender, receiver, settlement = (claims[role] for role in ("sender", "receiver", "settlement"))
    evidence = commitment(b"evidence", canonical_json({
        role: claim_digest(claim) for role, claim in claims.items()
    }))
    replay = check_replay(events.get(event), evidence)
    if replay:
        return TransferEvaluation(TransferResult(replay, isolated, "event identity already accepted",
                                                current.reference))
    policies = {account.account_id: account for account in initial.accounts}
    debit = policies.get(sender["sender"])
    credit = policies.get(receiver["receiver"])
    if (
        debit is None or credit is None
        or sender["source_id"] != debit.sender_source
        or receiver["source_id"] != credit.receiver_source
        or settlement["source_id"] not in initial.settlement_sources
    ):
        return TransferEvaluation(TransferResult(
            "rejected", isolated, "source is not authorized for the account or settlement", current.reference
        ))
    if sender["currency"] != debit.currency or receiver["currency"] != credit.currency:
        return TransferEvaluation(TransferResult(
            "rejected", isolated, "currency differs from retained accounts", current.reference
        ))
    try:
        balances = checked_balances(current.balances, sender, receiver)
    except TransferRejected as exc:
        return TransferEvaluation(TransferResult("rejected", isolated, str(exc), current.reference))
    _, reference = transition_payload(current.reference, event, evidence, balances)
    return TransferEvaluation(TransferResult("accepted", isolated, "consistent proposed transition",
                                            reference), evidence, balances)


class StateStore:
    """SQLite history with a caller-held genesis commitment and optional latest reference."""

    def __init__(self, path: Path, registry: SourceRegistry, initial_commitment: str):
        if not hex_digest(initial_commitment):
            raise ValueError("an independently supplied initial commitment is required")
        self.path = path
        self.registry = registry
        self.initial_commitment = initial_commitment

    @classmethod
    def create(cls, path: Path, registry: SourceRegistry, initial: InitialState) -> "StateStore":
        validate_assignments(initial, registry)
        path.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO initial_state VALUES (?, ?)", (initial.payload(), initial.digest))
        return cls(path, registry, initial.digest)

    def _read(self, db: sqlite3.Connection, expected: StateReference | None):
        rows = db.execute("SELECT payload, commitment FROM initial_state").fetchall()
        if len(rows) != 1:
            raise StateIntegrityError("expected one retained initial state")
        raw, digest = rows[0]
        initial = InitialState.read(raw)
        if initial.digest != digest or digest != self.initial_commitment:
            raise StateIntegrityError("initial commitment differs from the trusted initial state")
        policies = {account.account_id: account for account in initial.accounts}
        balances = {name: account.balance for name, account in policies.items()}
        reference = StateReference(0, digest)
        events = {}
        for sequence, event, raw, digest in db.execute(
            "SELECT sequence, event_id, payload, commitment FROM transitions ORDER BY sequence"
        ):
            transition = read_object(raw)
            if transition.keys() != {
                "version", "sequence", "event_id", "evidence_commitment", "previous_commitment",
                "balances",
            }:
                raise StateIntegrityError("invalid transition fields")
            resulting = transition["balances"]
            evidence = transition["evidence_commitment"]
            if (
                type(transition["version"]) is not int or transition["version"] != VERSION
                or sequence != reference.sequence + 1 or type(transition["sequence"]) is not int
                or transition["sequence"] != sequence or not identifier(event) or event in events
                or transition["event_id"] != event or not hex_digest(evidence)
                or transition["previous_commitment"] != reference.commitment
                or not isinstance(resulting, dict) or resulting.keys() != balances.keys()
                or any(type(value) is not int or value < 0 for value in resulting.values())
                or commitment(b"transition", raw) != digest
            ):
                raise StateIntegrityError("invalid retained transition chain")
            reference = StateReference(sequence, digest)
            balances = resulting
            events[event] = evidence
        if expected is not None and reference != expected:
            raise StateIntegrityError("state head differs from independently retained reference")
        return AcceptedState(reference, MappingProxyType(balances)), initial, events

    def verify(self, expected: StateReference | None = None) -> AcceptedState:
        with closing(read_only(self.path)) as db:
            db.execute("BEGIN")
            state, _, _ = self._read(db, expected)
        return state

    def _append(self, db: sqlite3.Connection, current: StateReference, event: str,
                evidence: str, balances: dict[str, int]) -> StateReference:
        payload, reference = transition_payload(current, event, evidence, balances)
        db.execute("INSERT INTO transitions VALUES (?, ?, ?, ?)",
                   (reference.sequence, event, payload, reference.commitment))
        return reference

    def submit(self, event_id: str, originals: Iterable[bytes], *,
               expected: StateReference | None = None) -> TransferResult:
        validation = validate_event(event_id, originals, self.registry)
        isolated = validation.classification
        if isolated != CORROBORATED:
            return TransferResult("rejected", isolated, "isolated evidence did not corroborate the transfer")
        with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            current, initial, events = self._read(db, expected)
            evaluation = evaluate_transfer(event_id, validation, current, initial, events)
            if evaluation.balances is not None:
                self._append(db, current.reference, event_id, evaluation.evidence, evaluation.balances)
        return evaluation.decision


def synthetic_bundle(event: str, sender: str, receiver: str, amount: int, before: tuple[int, int],
                     sources: tuple[str, str, str], registry: SourceRegistry) -> tuple[bytes, ...]:
    common = {"version": 1, "event_id": event, "sender": sender, "receiver": receiver,
              "amount_cents": amount, "currency": "USD"}
    debit = {**common, "source_id": sources[0], "role": "sender", "dependencies": {},
             "authorized": True, "balance_before": before[0], "balance_after": before[0] - amount}
    credit = {**common, "source_id": sources[1], "role": "receiver", "dependencies": {},
              "balance_before": before[1], "balance_after": before[1] + amount}
    execution = {**common, "source_id": sources[2], "role": "settlement", "executed": True,
                 "dependencies": {"sender": claim_digest(debit), "receiver": claim_digest(credit)}}
    return tuple(encode_claim(claim, registry.get(claim["source_id"]).key)
                 for claim in (debit, credit, execution))


def experiment(directory: Path) -> dict:
    registry = SourceRegistry({
        name: Source(role, secrets.token_bytes(32), name)
        for name, role in (("alice-debit", "sender"), ("alice-credit", "receiver"),
                           ("bob-debit", "sender"), ("bob-credit", "receiver"),
                           ("settler", "settlement"))
    })
    initial = InitialState((
        Account("Alice", "USD", 1000, "alice-debit", "alice-credit"),
        Account("Bob", "USD", 100, "bob-debit", "bob-credit"),
    ), ("settler",))

    def bundle(event, amount, before, sender_source="alice-debit"):
        return synthetic_bundle(event, "Alice", "Bob", amount, before,
                                (sender_source, "bob-credit", "settler"), registry)

    def compare(store, event, claims):
        result = store.submit(event, claims)
        return {"isolated": result.isolated_classification, "continuity": result.status,
                "reason": result.reason}

    store = StateStore.create(directory / "sequential.sqlite", registry, initial)
    backup = directory / "rollback.sqlite"
    shutil.copyfile(store.path, backup)
    first = bundle("first", 600, (1000, 100))
    results = {"genuine_first": compare(store, "first", first)}
    results["genuine_second"] = compare(store, "second", bundle("second", 150, (400, 700)))
    results["obsolete_balance"] = compare(store, "obsolete", bundle("obsolete", 600, (1000, 100)))
    results["fabricated_prior"] = compare(store, "fabricated", bundle("fabricated", 150, (350, 750)))
    results["unauthorized_account"] = compare(
        store, "unauthorized", bundle("unauthorized", 50, (250, 850), "bob-debit")
    )
    results["exact_replay"] = compare(store, "first", first)
    results["conflicting_reuse"] = compare(store, "first", bundle("first", 100, (250, 850)))
    missing = StateStore.create(directory / "missing.sqlite", registry, initial)
    results["missing_transition"] = compare(missing, "second", bundle("second", 150, (400, 700)))
    external_journal = frozenset(("first", "second"))
    non_event = "non-event"
    results["false_external_event"] = {
        **compare(store, non_event, bundle(non_event, 50, (250, 850))),
        "occurred_in_external_fixture": non_event in external_journal,
    }

    race = StateStore.create(directory / "concurrent.sqlite", registry, initial)
    ready = Barrier(2)

    def spend(event):
        claims = bundle(event, 700, (1000, 100))
        ready.wait(timeout=5)
        return compare(race, event, claims)

    with ThreadPoolExecutor(max_workers=2) as pool:
        concurrent = sorted(pool.map(spend, ("race-1", "race-2")), key=lambda row: row["continuity"])
    results["concurrent_spends"] = {"outcomes": concurrent, "balances": dict(race.verify().balances)}

    pin = store.verify().reference
    shutil.copyfile(backup, store.path)
    try:
        store.submit("first", first, expected=pin)
    except StateIntegrityError as exc:
        results["rollback_with_retained_head"] = {"continuity": "blocked", "reason": str(exc)}
    results["rollback_without_retained_head"] = compare(store, "first", first)
    return results


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    with TemporaryDirectory() as directory:
        print(json.dumps(experiment(Path(directory)), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
