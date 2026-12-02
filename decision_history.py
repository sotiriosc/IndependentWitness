"""Preserve original evidence and independently replay synthetic transfer decisions."""

import argparse
from contextlib import closing
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Iterable, Mapping

import input_validation
import state_validation
from independent_witness import canonical_json, read_only
from input_validation import Source, SourceRegistry, hex_digest, identifier, validate_event
from state_validation import (
    AcceptedState, Account, InitialState, StateIntegrityError, StateReference, TransferResult,
    evaluate_transfer, read_object, synthetic_bundle, transition_payload, validate_assignments,
)


VERSION = 1
IDENTIFIED_FORMAT = 2
DOMAIN = b"IndependentWitness/decision-history/v1/"
SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE policy (payload BLOB NOT NULL, key_confirmation TEXT NOT NULL);
CREATE TABLE decisions (
    sequence INTEGER PRIMARY KEY,
    payload BLOB NOT NULL,
    digest TEXT NOT NULL
);
"""


class ReplayError(StateIntegrityError):
    """Supplied policy or independently recomputed results disagree with history."""


def digest(purpose: bytes, payload: bytes) -> str:
    return sha256(DOMAIN + purpose + b"\0" + payload).hexdigest()


@dataclass(frozen=True)
class HistoricalPolicy:
    initial: InitialState
    sources: Mapping[str, Source] = field(repr=False)
    registry: SourceRegistry = field(init=False, repr=False)

    def __post_init__(self):
        sources = MappingProxyType(dict(self.sources))
        registry = SourceRegistry(sources)
        validate_assignments(self.initial, registry)
        object.__setattr__(self, "sources", sources)
        object.__setattr__(self, "registry", registry)

    def payload(self) -> bytes:
        return canonical_json({
            "version": VERSION,
            "input_protocol": input_validation.VERSION,
            "state_protocol": state_validation.VERSION,
            "initial": json.loads(self.initial.payload()),
            "initial_commitment": self.initial.digest,
            "sources": {
                identity: {"role": source.role, "provenance_domain": source.provenance_domain}
                for identity, source in self.sources.items()
            },
        })

    def key_confirmation(self) -> str:
        policy = digest(b"policy", self.payload())
        tags = {
            identity: hmac.digest(
                source.key, DOMAIN + b"key-check\0" + canonical_json([policy, identity]), "sha256"
            ).hex()
            for identity, source in self.sources.items()
        }
        return digest(b"keys", canonical_json(tags))


@dataclass(frozen=True)
class DecisionReference:
    sequence: int
    digest: str

    def __post_init__(self):
        if type(self.sequence) is not int or self.sequence < 0 or not hex_digest(self.digest):
            raise ValueError("invalid decision reference")


@dataclass(frozen=True)
class RecordedDecision:
    reference: DecisionReference
    payload: bytes

    def read(self) -> dict:
        return json.loads(self.payload)


@dataclass(frozen=True)
class AuditedHistory:
    reference: DecisionReference
    state: AcceptedState
    decisions: tuple[RecordedDecision, ...]


@dataclass(frozen=True)
class HistorySnapshot:
    policy_payload: bytes
    key_confirmation: str
    history_id: str | None
    audit: AuditedHistory

    @property
    def policy_commitment(self) -> str:
        return digest(b"policy", self.policy_payload)

    @property
    def format_version(self) -> int:
        return VERSION if self.history_id is None else IDENTIFIED_FORMAT


class History:
    """An in-memory scan of one SQLite snapshot or a fresh semantic replay."""

    def __init__(self, policy_payload: bytes, key_confirmation: str, history_id: str | None = None):
        policy = read_object(policy_payload)
        if (
            policy.keys() != {
                "version", "input_protocol", "state_protocol", "initial", "initial_commitment", "sources"
            }
            or any(type(policy[field]) is not int or policy[field] != version for field, version in (
                ("version", VERSION), ("input_protocol", input_validation.VERSION),
                ("state_protocol", state_validation.VERSION),
            ))
            or not isinstance(policy["sources"], dict) or not hex_digest(key_confirmation)
        ):
            raise StateIntegrityError("invalid retained policy")
        self.initial = InitialState.read(canonical_json(policy["initial"]))
        if self.initial.digest != policy["initial_commitment"]:
            raise StateIntegrityError("initial state differs from policy commitment")
        self.policy_payload = policy_payload
        self.key_confirmation = key_confirmation
        self.history_id = history_id
        self.policy_digest = digest(b"policy", policy_payload)
        root = digest(b"genesis", canonical_json([self.policy_digest, key_confirmation]))
        if history_id is not None:
            if not identifier(history_id):
                raise StateIntegrityError("invalid decision history identity")
            root = digest(b"identified-genesis", canonical_json([IDENTIFIED_FORMAT, history_id, root]))
        self.reference = DecisionReference(0, root)
        self.state = AcceptedState(StateReference(0, self.initial.digest), MappingProxyType({
            account.account_id: account.balance for account in self.initial.accounts
        }))
        self.events = {}
        self.decisions = []

    def require_policy(self, policy_payload: bytes, key_confirmation: str) -> None:
        if policy_payload != self.policy_payload:
            raise ReplayError("supplied policy differs from retained policy")
        if not hmac.compare_digest(key_confirmation, self.key_confirmation):
            raise ReplayError("supplied historical keys differ from original keys")

    def audit(self) -> AuditedHistory:
        return AuditedHistory(self.reference, self.state, tuple(self.decisions))

    def snapshot(self) -> HistorySnapshot:
        return HistorySnapshot(self.policy_payload, self.key_confirmation, self.history_id, self.audit())

    def record(self, event: str, originals: tuple[bytes, ...], policy: HistoricalPolicy) -> bytes:
        if identifier(event):
            validation = validate_event(event, originals, policy.registry)
            evaluation = evaluate_transfer(event, validation, self.state, policy.initial, self.events)
            decision = evaluation.decision
            evidence = evaluation.evidence
            balances = evaluation.balances
            findings = asdict(validation)
            for entry in findings["inputs"]:
                del entry["original"]
        else:
            decision = TransferResult("rejected", "not_checked", "invalid requested event identity")
            evidence = balances = findings = None
        return canonical_json({
            "version": VERSION,
            "sequence": self.reference.sequence + 1,
            "requested_event": event,
            "policy_commitment": self.policy_digest,
            "original_inputs_hex": [raw.hex() for raw in originals],
            "validation": findings,
            "decision": {"status": decision.status, "reason": decision.reason,
                         "isolated_classification": decision.isolated_classification},
            "prior_state": asdict(self.state.reference),
            "resulting_state": asdict(decision.reference or self.state.reference),
            "resulting_balances": dict(self.state.balances) if balances is None else balances,
            "evidence_commitment": evidence,
            "previous_decision_digest": self.reference.digest,
        })

    def add(self, entry: RecordedDecision) -> None:
        record = read_object(entry.payload)
        sequence = self.reference.sequence + 1
        if record.keys() != {
            "version", "sequence", "requested_event", "policy_commitment", "original_inputs_hex",
            "validation", "decision", "prior_state", "resulting_state", "resulting_balances",
            "evidence_commitment", "previous_decision_digest",
        }:
            raise StateIntegrityError("invalid decision fields")
        if (
            entry.reference.sequence != sequence or type(record["sequence"]) is not int
            or record["sequence"] != sequence or type(record["version"]) is not int
            or record["version"] != VERSION or record["policy_commitment"] != self.policy_digest
            or record["previous_decision_digest"] != self.reference.digest
            or digest(b"decision", entry.payload) != entry.reference.digest
        ):
            raise StateIntegrityError(f"invalid decision chain at submission {sequence}")
        event, decision = record["requested_event"], record["decision"]
        balances, evidence = record["resulting_balances"], record["evidence_commitment"]
        try:
            prior = StateReference(**record["prior_state"])
            resulting = StateReference(**record["resulting_state"])
        except (TypeError, ValueError) as exc:
            raise StateIntegrityError("invalid accepted state reference") from exc
        if (
            not isinstance(event, str) or not isinstance(decision, dict)
            or decision.keys() != {"status", "reason", "isolated_classification"}
            or not all(isinstance(value, str) for value in decision.values())
            or not isinstance(balances, dict) or balances.keys() != self.state.balances.keys()
            or any(type(value) is not int or value < 0 for value in balances.values())
            or prior != self.state.reference
        ):
            raise StateIntegrityError("invalid retained decision state")
        original_bytes(record)
        if decision["status"] == "accepted":
            if not identifier(event) or event in self.events or not hex_digest(evidence):
                raise StateIntegrityError("invalid accepted event identity or evidence commitment")
            _, required = transition_payload(prior, event, evidence, balances)
            if resulting != required:
                raise StateIntegrityError("invalid resulting accepted state commitment")
            self.events[event] = evidence
        elif (
            decision["status"] not in ("rejected", "exact_replay", "conflicting_event_reuse")
            or resulting != prior or balances != self.state.balances or evidence is not None
        ):
            raise StateIntegrityError("non-accepted decision changed accepted state")
        self.reference = entry.reference
        self.state = AcceptedState(resulting, MappingProxyType(balances))
        self.decisions.append(entry)


def original_bytes(record: dict) -> tuple[bytes, ...]:
    encoded = record["original_inputs_hex"]
    if not isinstance(encoded, list):
        raise StateIntegrityError("invalid retained evidence input list")
    try:
        originals = tuple(bytes.fromhex(value) for value in encoded)
    except (TypeError, ValueError) as exc:
        raise StateIntegrityError("invalid retained evidence bytes") from exc
    if any(raw.hex() != value for raw, value in zip(originals, encoded)):
        raise StateIntegrityError("noncanonical retained evidence bytes")
    return originals


class DecisionHistory:
    def __init__(self, path: Path):
        self.path = path

    @classmethod
    def create(cls, path: Path, policy: HistoricalPolicy, *, history_id: str | None = None) -> "DecisionHistory":
        if history_id is not None and not identifier(history_id):
            raise ValueError("invalid decision history identity")
        path.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO policy VALUES (?, ?)", (policy.payload(), policy.key_confirmation()))
            if history_id is not None:
                db.execute("CREATE TABLE history_identity (identity TEXT NOT NULL)")
                db.execute("INSERT INTO history_identity VALUES (?)", (history_id,))
                db.execute(f"PRAGMA user_version={IDENTIFIED_FORMAT}")
        return cls(path)

    def _read(self, db: sqlite3.Connection, expected: DecisionReference | None, *, prefix=False) -> History:
        version, = db.execute("PRAGMA user_version").fetchone()
        history_id = None
        if version == IDENTIFIED_FORMAT:
            identities = db.execute("SELECT identity FROM history_identity").fetchall()
            if len(identities) != 1 or not identifier(identities[0][0]):
                raise StateIntegrityError("expected one valid decision history identity")
            history_id = identities[0][0]
        elif version != 0:
            raise StateIntegrityError("unsupported decision history format")
        rows = db.execute("SELECT payload, key_confirmation FROM policy").fetchall()
        if len(rows) != 1:
            raise StateIntegrityError("expected one retained policy")
        history = History(*rows[0], history_id)
        query = "SELECT sequence, payload, digest FROM decisions"
        parameters = ()
        if prefix:
            if expected is None:
                raise ValueError("a retained head is required to select a prefix")
            query += " WHERE sequence <= ?"
            parameters = (expected.sequence,)
        for sequence, raw, stored in db.execute(query + " ORDER BY sequence", parameters):
            try:
                reference = DecisionReference(sequence, stored)
            except ValueError as exc:
                raise StateIntegrityError("invalid retained decision reference") from exc
            history.add(RecordedDecision(reference, raw))
        if expected is not None and history.reference != expected:
            raise StateIntegrityError("decision head differs from independently retained reference")
        return history

    def _append(self, db: sqlite3.Connection, entry: RecordedDecision) -> None:
        db.execute("INSERT INTO decisions VALUES (?, ?, ?)",
                   (entry.reference.sequence, entry.payload, entry.reference.digest))

    def submit(self, event: str, originals: Iterable[bytes], policy: HistoricalPolicy, *,
               expected: DecisionReference | None = None) -> RecordedDecision:
        originals = tuple(originals)
        if not isinstance(event, str) or any(not isinstance(raw, bytes) for raw in originals):
            raise TypeError("submit requires a requested event string and original input bytes")
        with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            history = self._read(db, expected)
            history.require_policy(policy.payload(), policy.key_confirmation())
            raw = history.record(event, originals, policy)
            entry = RecordedDecision(DecisionReference(history.reference.sequence + 1,
                                                       digest(b"decision", raw)), raw)
            history.add(entry)
            self._append(db, entry)
        return entry

    def verify_structure(self, expected: DecisionReference | None) -> AuditedHistory:
        return self.read_snapshot(expected).audit

    def read_snapshot(self, expected: DecisionReference | None, *, prefix=False) -> HistorySnapshot:
        with closing(read_only(self.path)) as db:
            db.execute("BEGIN")
            return self._read(db, expected, prefix=prefix).snapshot()

    def replay(self, policy: HistoricalPolicy, *, expected: DecisionReference | None) -> AuditedHistory:
        return replay_snapshot(self.read_snapshot(expected), policy)


def replay_snapshot(snapshot: HistorySnapshot, policy: HistoricalPolicy) -> AuditedHistory:
    replayed = History(policy.payload(), policy.key_confirmation(), snapshot.history_id)
    replayed.require_policy(snapshot.policy_payload, snapshot.key_confirmation)
    for entry in snapshot.audit.decisions:
        record = entry.read()
        computed = replayed.record(record["requested_event"], original_bytes(record), policy)
        if computed != entry.payload:
            raise ReplayError(f"semantic replay disagrees at submission {entry.reference.sequence}")
        replayed.add(RecordedDecision(DecisionReference(replayed.reference.sequence + 1,
                                                       digest(b"decision", computed)), computed))
    return replayed.audit()


def experiment(directory: Path) -> dict:
    sources = {name: Source(role, secrets.token_bytes(32), name) for name, role in (
        ("alice-debit", "sender"), ("alice-credit", "receiver"), ("bob-debit", "sender"),
        ("bob-credit", "receiver"), ("settler", "settlement"),
    )}
    policy = HistoricalPolicy(InitialState((
        Account("Alice", "USD", 1000, "alice-debit", "alice-credit"),
        Account("Bob", "USD", 100, "bob-debit", "bob-credit"),
    ), ("settler",)), sources)
    history = DecisionHistory.create(directory / "preserved.sqlite", policy)
    operational = state_validation.StateStore.create(directory / "operational.sqlite",
                                                      policy.registry, policy.initial)
    source = directory / "source.sqlite"
    with closing(sqlite3.connect(source)) as db, db:
        db.execute("CREATE TABLE claims (position INTEGER PRIMARY KEY, raw BLOB NOT NULL)")
        db.executemany("INSERT INTO claims (raw) VALUES (?)", ((raw,) for raw in synthetic_bundle(
            "genuine", "Alice", "Bob", 250, (1000, 100),
            ("alice-debit", "bob-credit", "settler"), policy.registry,
        )))
        first = tuple(raw for (raw,) in db.execute("SELECT raw FROM claims ORDER BY position"))
    operational.submit("genuine", first)
    history.submit("genuine", first, policy)
    history.submit("broken", (b"\xff", b"\xff"), policy)
    history.submit("genuine", first, policy)
    final = history.submit("non-event", synthetic_bundle(
        "non-event", "Alice", "Bob", 50, (750, 350),
        ("alice-debit", "bob-credit", "settler"), policy.registry,
    ), policy)
    source.unlink()
    operational.path.unlink()
    replayed = DecisionHistory(history.path).replay(policy, expected=final.reference)
    external_journal = {"genuine"}
    return {
        "source_and_operational_databases_removed": not source.exists() and not operational.path.exists(),
        "replayed_decisions": [entry.read()["decision"]["status"] for entry in replayed.decisions],
        "malformed_originals_recovered_hex": replayed.decisions[1].read()["original_inputs_hex"],
        "accepted_state": asdict(replayed.state.reference),
        "accepted_balances": dict(replayed.state.balances),
        "decision_reference": asdict(replayed.reference),
        "last_accepted_event_in_external_fixture": final.read()["requested_event"] in external_journal,
    }


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    with TemporaryDirectory() as directory:
        print(json.dumps(experiment(Path(directory)), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
