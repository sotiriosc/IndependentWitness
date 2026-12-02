"""Bind identified decision history to a separate typed temporal archive."""

import argparse
from contextlib import closing
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory

from decision_history import (
    IDENTIFIED_FORMAT, AuditedHistory, DecisionHistory, DecisionReference, HistoricalPolicy,
    replay_snapshot,
)
from independent_witness import canonical_json, utc_now
from input_validation import Source, identifier
from state_anchor import AnchorError, AnchoredAuthority, Closure, ClosureArchive, is_digest
from state_validation import Account, InitialState, StateStore, synthetic_bundle
from temporal_reference import REFERENCE_SCHEMA, TemporalAuthority, tag_matches, valid_tick


TYPED_VERSION = 1
CLOSURE_FORMAT = 2
DOMAIN = b"IndependentWitness/typed-anchor/v1/"
RECEIPT_PURPOSE = b"typed-evidence-receipt/v1"
TYPED_SCHEMA = REFERENCE_SCHEMA + """
CREATE TABLE receipts (
    tick INTEGER NOT NULL REFERENCES states(tick),
    commitment TEXT NOT NULL,
    envelope BLOB NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY (tick, commitment)
);
"""


def typed_digest(purpose: bytes, payload: bytes) -> str:
    return sha256(DOMAIN + purpose + b"\0" + payload).hexdigest()


@dataclass(frozen=True)
class DecisionCommitment:
    version: int
    evidence_type: str
    history_id: str
    history_format_version: int
    policy_commitment: str
    submission_sequence: int
    head_digest: str

    def __post_init__(self):
        if (
            type(self.version) is not int or self.version != TYPED_VERSION
            or self.evidence_type != "decision-history" or not identifier(self.history_id)
            or type(self.history_format_version) is not int or self.history_format_version != IDENTIFIED_FORMAT
            or not is_digest(self.policy_commitment)
            or type(self.submission_sequence) is not int or not 0 <= self.submission_sequence < 2**63
            or not is_digest(self.head_digest)
        ):
            raise AnchorError("invalid typed decision-history commitment")

    def payload(self) -> bytes:
        return canonical_json(asdict(self))

    @property
    def digest(self) -> str:
        return typed_digest(b"evidence", self.payload())


def commit_history(history: DecisionHistory, expected: DecisionReference) -> DecisionCommitment:
    if not isinstance(expected, DecisionReference):
        raise AnchorError("a decision history head is required")
    snapshot = history.read_snapshot(expected)
    if snapshot.history_id is None:
        raise AnchorError("typed anchoring requires identified decision history")
    return DecisionCommitment(
        TYPED_VERSION, "decision-history", snapshot.history_id, snapshot.format_version,
        snapshot.policy_commitment, expected.sequence, expected.digest,
    )


@dataclass(frozen=True)
class TypedReceipt:
    protocol_version: int
    session_id: str
    tick: int
    grid_fingerprint: str
    evidence: DecisionCommitment
    tag: str

    def __post_init__(self):
        if isinstance(self.evidence, dict):
            object.__setattr__(self, "evidence", DecisionCommitment(**self.evidence))
        if (
            type(self.protocol_version) is not int or self.protocol_version != TYPED_VERSION
            or not isinstance(self.session_id, str) or not self.session_id or not valid_tick(self.tick)
            or not is_digest(self.grid_fingerprint) or type(self.evidence) is not DecisionCommitment
            or not is_digest(self.tag)
        ):
            raise AnchorError("invalid typed receipt")

    def payload(self) -> dict:
        return {
            "protocol_version": self.protocol_version, "session_id": self.session_id,
            "tick": self.tick, "grid_fingerprint": self.grid_fingerprint,
            "evidence_digest": self.evidence.digest,
        }


@dataclass(frozen=True)
class TypedArchiveReference:
    closure_format_version: int
    session_id: str
    tick: int
    digest: str

    def __post_init__(self):
        if (
            type(self.closure_format_version) is not int or self.closure_format_version != CLOSURE_FORMAT
            or not isinstance(self.session_id, str) or not self.session_id
            or (not valid_tick(self.tick) and (type(self.tick) is not int or self.tick != 0))
            or not is_digest(self.digest)
            or (self.tick == 0 and self.digest != typed_digest(b"closure-genesis", canonical_json(self.session_id)))
        ):
            raise AnchorError("invalid typed archive reference")


@dataclass(frozen=True)
class TypedClosure(Closure):
    receipts: tuple[TypedReceipt, ...]
    format_version = CLOSURE_FORMAT
    receipt_kind = TypedReceipt

    def __post_init__(self):
        self._validate_header()
        last = ""
        for receipt in self.receipts:
            if (
                type(receipt) is not TypedReceipt or receipt.session_id != self.session_id
                or receipt.tick != self.tick or receipt.grid_fingerprint != self.grid_fingerprint
                or receipt.evidence.digest <= last
            ):
                raise AnchorError("invalid, duplicate, or unordered typed closure receipt")
            last = receipt.evidence.digest

    def reference(self) -> TypedArchiveReference:
        return TypedArchiveReference(CLOSURE_FORMAT, self.session_id, self.tick,
                                     typed_digest(b"closure", self.payload()))


class TypedClosureArchive(ClosureArchive):
    storage_version = CLOSURE_FORMAT
    closure_kind = TypedClosure

    @staticmethod
    def _genesis(session_id: str) -> TypedArchiveReference:
        return TypedArchiveReference(CLOSURE_FORMAT, session_id, 0,
                                     typed_digest(b"closure-genesis", canonical_json(session_id)))

    def verify_finalized(self, receipt: TypedReceipt, reference: TypedArchiveReference) -> bool:
        if type(reference) is not TypedArchiveReference:
            raise AnchorError("an independently retained typed closure reference is required")
        chain = self.pinned_chain(reference)
        return (type(receipt) is TypedReceipt and receipt.tick <= len(chain)
                and receipt in chain[receipt.tick - 1].receipts)


class _TypedStorage(TemporalAuthority):
    storage_version = CLOSURE_FORMAT
    schema = TYPED_SCHEMA


class TypedAuthority(AnchoredAuthority):
    """Local typed coordinator using the existing reference-state and closure ordering."""

    closure_kind = TypedClosure

    def __init__(self, path: Path, archive_path: Path, key: bytes, *, create=False,
                 random_bytes=None, clock=utc_now):
        if path.resolve() == archive_path.resolve():
            raise AnchorError("authority and closure archive require separate files")
        authority = _TypedStorage(path, key, create=create, random_bytes=random_bytes, clock=clock)
        archive = (TypedClosureArchive.create(archive_path, authority.session_id) if create
                   else TypedClosureArchive(archive_path))
        super().__init__(authority, archive)

    def _issued(self, db, state) -> tuple[TypedReceipt, ...]:
        receipts = []
        for commitment, raw, tag in db.execute(
            "SELECT commitment, envelope, tag FROM receipts WHERE tick=? ORDER BY commitment", (state.tick,)
        ):
            try:
                evidence = DecisionCommitment(**json.loads(raw))
            except (ValueError, TypeError, RecursionError) as exc:
                raise AnchorError("invalid stored typed commitment") from exc
            receipt = TypedReceipt(TYPED_VERSION, state.session_id, state.tick, state.grid_fingerprint,
                                   evidence, tag)
            if (
                raw != evidence.payload() or commitment != evidence.digest
                or not tag_matches(tag, self.authority._mac(RECEIPT_PURPOSE, receipt.payload()))
            ):
                raise AnchorError("invalid typed issuance log")
            receipts.append(receipt)
        return tuple(receipts)

    def submit(self, evidence: DecisionCommitment, *, expected: TypedArchiveReference, tick=None) -> TypedReceipt:
        if type(evidence) is not DecisionCommitment:
            raise AnchorError("typed decision commitment required")
        with self.authority._transaction(write=True) as db:
            state = self._consistent(db, expected)
            if tick is not None and (not valid_tick(tick) or tick != state.tick):
                raise AnchorError("requested tick is not the unfinalized active state")
            unsigned = TypedReceipt(TYPED_VERSION, state.session_id, state.tick, state.grid_fingerprint,
                                    evidence, "0" * 64)
            receipt = replace(unsigned, tag=self.authority._mac(RECEIPT_PURPOSE, unsigned.payload()))
            saved = db.execute(
                "INSERT INTO receipts VALUES (?, ?, ?, ?) ON CONFLICT(tick, commitment) DO NOTHING",
                (state.tick, evidence.digest, evidence.payload(), receipt.tag),
            )
            if saved.rowcount != 1:
                raise AnchorError("typed commitment already submitted in this state")
        return receipt

    def verify_provisional(self, receipt: TypedReceipt, *, expected: TypedArchiveReference) -> bool:
        with self.authority._transaction() as db:
            state = self._consistent(db, expected)
            return type(receipt) is TypedReceipt and receipt in self._issued(db, state)


@dataclass(frozen=True)
class Verification:
    cryptographic_integrity: str = "not_checked"
    historical_finalization: str = "not_checked"
    semantic_replay: str = "not_checked"
    external_event_truth: str = "unestablished"
    reason: str | None = None
    reconstruction: AuditedHistory | None = None


def verify_anchored(history: DecisionHistory, policy: HistoricalPolicy, receipt: TypedReceipt,
                    archive: TypedClosureArchive, *, reference: TypedArchiveReference,
                    expected_history_id: str) -> Verification:
    if type(receipt) is not TypedReceipt:
        return Verification(historical_finalization="rejected", reason="typed decision receipt required")
    try:
        if not archive.verify_finalized(receipt, reference):
            return Verification(historical_finalization="rejected", reason="receipt absent from anchored closure")
    except (ValueError, sqlite3.Error, OSError) as exc:
        return Verification(historical_finalization="rejected", reason=str(exc))

    evidence = receipt.evidence
    try:
        if evidence.history_id != expected_history_id:
            raise AnchorError("receipt identifies a different history")
        head = DecisionReference(evidence.submission_sequence, evidence.head_digest)
        snapshot = history.read_snapshot(head, prefix=True)
        if snapshot.history_id != expected_history_id or snapshot.format_version != evidence.history_format_version:
            raise AnchorError("preserved history identity or format differs from receipt")
        if snapshot.policy_commitment != evidence.policy_commitment:
            raise AnchorError("preserved policy commitment differs from receipt")
    except (ValueError, sqlite3.Error, OSError) as exc:
        return Verification("rejected", "verified", reason=str(exc))

    try:
        reconstruction = replay_snapshot(snapshot, policy)
    except ValueError as exc:
        return Verification("verified", "verified", "rejected", reason=str(exc))
    return Verification("verified", "verified", "verified", reconstruction=reconstruction)


def experiment(directory: Path) -> dict:
    sources = {name: Source(role, secrets.token_bytes(32), name) for name, role in (
        ("alice-debit", "sender"), ("alice-credit", "receiver"), ("bob-debit", "sender"),
        ("bob-credit", "receiver"), ("settler", "settlement"),
    )}
    policy = HistoricalPolicy(InitialState((
        Account("Alice", "USD", 1000, "alice-debit", "alice-credit"),
        Account("Bob", "USD", 100, "bob-debit", "bob-credit"),
    ), ("settler",)), sources)
    identity = "demo-" + secrets.token_hex(16)
    history = DecisionHistory.create(directory / "history.sqlite", policy, history_id=identity)
    operational = StateStore.create(directory / "operational.sqlite", policy.registry, policy.initial)
    source = directory / "source.sqlite"
    with closing(sqlite3.connect(source)) as db, db:
        db.execute("CREATE TABLE claims (position INTEGER PRIMARY KEY, raw BLOB NOT NULL)")
        db.executemany("INSERT INTO claims (raw) VALUES (?)", ((raw,) for raw in synthetic_bundle(
            "genuine", "Alice", "Bob", 250, (1000, 100),
            ("alice-debit", "bob-credit", "settler"), policy.registry,
        )))
        originals = tuple(raw for (raw,) in db.execute("SELECT raw FROM claims ORDER BY position"))
    operational.submit("genuine", originals)
    history.submit("genuine", originals, policy)
    history.submit("malformed", (b"\xff", b"\xff"), policy)
    final = history.submit("non-event", synthetic_bundle(
        "non-event", "Alice", "Bob", 50, (750, 350),
        ("alice-debit", "bob-credit", "settler"), policy.registry,
    ), policy)
    authority_path = directory / "authority.sqlite"
    archive_path = directory / "closure.sqlite"
    coordinator = TypedAuthority(authority_path, archive_path, secrets.token_bytes(32), create=True)
    genesis = coordinator.archive.head()
    receipt = coordinator.submit(commit_history(history, final.reference), expected=genesis)
    provisional = coordinator.verify_provisional(receipt, expected=genesis)
    finalized_before_closure = coordinator.archive.verify_finalized(receipt, genesis)
    reference = coordinator.advance(expected=genesis).reference()
    del coordinator
    source.unlink()
    operational.path.unlink()
    authority_path.unlink()
    result = verify_anchored(history, policy, receipt, TypedClosureArchive(archive_path),
                             reference=reference, expected_history_id=identity)
    if result.reconstruction is None:
        raise AnchorError(result.reason)
    reconstructed = result.reconstruction
    return {
        "provisional_before_closure": provisional,
        "finalized_before_closure": finalized_before_closure,
        "closure_reference": asdict(reference),
        "receipt": asdict(receipt),
        "cryptographic_integrity": result.cryptographic_integrity,
        "historical_finalization": result.historical_finalization,
        "semantic_replay": result.semantic_replay,
        "external_event_truth": result.external_event_truth,
        "replayed_decisions": [entry.read()["decision"]["status"] for entry in reconstructed.decisions],
        "malformed_originals_hex": reconstructed.decisions[1].read()["original_inputs_hex"],
        "balances": dict(reconstructed.state.balances),
        "source_operational_and_authority_databases_removed": all(
            not path.exists() for path in (source, operational.path, authority_path)
        ),
        "last_event_in_external_fixture": final.read()["requested_event"] in {"genuine"},
    }


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    with TemporaryDirectory() as directory:
        print(json.dumps(experiment(Path(directory)), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
