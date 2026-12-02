"""Archive finalized temporal states independently of the receipt authority."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Protocol

from independent_witness import Checkpoint, canonical_json, read_only, unique_object
from temporal_reference import (
    PROTOCOL_VERSION, Receipt, ReferenceState, TemporalAuthority, checkpoint_commitment,
    tag_matches, valid_tick,
)


GENESIS = "0" * 64
CLOSURE_VERSION = 1
CLOSURE_DOMAIN = b"IndependentWitness/state-anchor/closure/v1\0"


class AnchorError(ValueError):
    """The archive or authority cannot support the requested operation."""


def is_digest(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class ArchiveHead:
    session_id: str
    tick: int
    digest: str

    def __post_init__(self):
        if (
            not isinstance(self.session_id, str) or not self.session_id
            or (not valid_tick(self.tick) and (type(self.tick) is not int or self.tick != 0))
            or not is_digest(self.digest) or (self.tick == 0 and self.digest != GENESIS)
        ):
            raise AnchorError("invalid archive reference")


@dataclass(frozen=True)
class Closure:
    session_id: str
    tick: int
    grid_fingerprint: str
    timestamp: str
    receipts: tuple[Receipt, ...]
    previous_digest: str
    format_version = CLOSURE_VERSION
    receipt_kind = Receipt

    def _validate_header(self):
        if (
            not isinstance(self.session_id, str) or not self.session_id
            or not valid_tick(self.tick) or not is_digest(self.grid_fingerprint)
            or not isinstance(self.timestamp, str) or not self.timestamp
            or not is_digest(self.previous_digest) or not isinstance(self.receipts, tuple)
        ):
            raise AnchorError("invalid closure fields")

    def __post_init__(self):
        self._validate_header()
        last_commitment = ""
        for receipt in self.receipts:
            if (
                type(receipt.protocol_version) is not int
                or receipt.protocol_version != PROTOCOL_VERSION
                or receipt.session_id != self.session_id
                or not valid_tick(receipt.tick) or receipt.tick != self.tick
                or receipt.grid_fingerprint != self.grid_fingerprint
                or not is_digest(receipt.checkpoint_commitment) or not is_digest(receipt.tag)
                or receipt.checkpoint_commitment <= last_commitment
            ):
                raise AnchorError("invalid, duplicate, or unordered closure receipt")
            last_commitment = receipt.checkpoint_commitment

    def payload(self) -> bytes:
        return canonical_json({
            "version": self.format_version, "session_id": self.session_id, "tick": self.tick,
            "grid_fingerprint": self.grid_fingerprint, "timestamp": self.timestamp,
            "receipts": [asdict(receipt) for receipt in self.receipts],
            "receipt_count": len(self.receipts), "previous_digest": self.previous_digest,
        })

    def reference(self) -> ArchiveHead:
        return ArchiveHead(self.session_id, self.tick, sha256(CLOSURE_DOMAIN + self.payload()).hexdigest())

    @classmethod
    def read(cls, payload: bytes) -> "Closure":
        try:
            fields = json.loads(payload, object_pairs_hook=unique_object)
            fields.pop("version")
            fields.pop("receipt_count")
            fields["receipts"] = tuple(cls.receipt_kind(**record) for record in fields["receipts"])
            closure = cls(**fields)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise AnchorError("invalid archived closure payload") from exc
        if payload != closure.payload():
            raise AnchorError("noncanonical archived closure payload")
        return closure


def finalized_membership(chain: tuple[Closure, ...], receipt: Receipt, checkpoint: Checkpoint) -> bool:
    return (
        valid_tick(receipt.tick) and receipt.tick <= len(chain)
        and type(receipt.protocol_version) is int
        and receipt.checkpoint_commitment == checkpoint_commitment(checkpoint)
        and receipt in chain[receipt.tick - 1].receipts
    )


class ClosureArchive:
    """Separate append-only store. Callers obtain references from its trusted custodian."""

    storage_version = 0
    closure_kind = Closure

    def __init__(self, path: Path):
        self.path = path

    @staticmethod
    def _genesis(session_id: str):
        return ArchiveHead(session_id, 0, GENESIS)

    @classmethod
    def create(cls, path: Path, session_id: str) -> "ClosureArchive":
        cls._genesis(session_id)
        path.touch(exist_ok=False, mode=0o600)
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE archive (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    session_id TEXT NOT NULL
                );
                CREATE TABLE closures (
                    tick INTEGER PRIMARY KEY CHECK (tick > 0),
                    payload BLOB NOT NULL,
                    digest TEXT NOT NULL
                );
            """)
            db.execute("INSERT INTO archive VALUES (1, ?)", (session_id,))
            if cls.storage_version:
                db.execute(f"PRAGMA user_version={cls.storage_version}")
        return cls(path)

    @contextmanager
    def _transaction(self, *, write=False):
        if write:
            db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True)
        else:
            db = read_only(self.path)
        with closing(db), db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    def _chain(self, db: sqlite3.Connection, through=None) -> tuple[ArchiveHead, tuple[Closure, ...]]:
        version, = db.execute("PRAGMA user_version").fetchone()
        if version != self.storage_version:
            raise AnchorError("archive storage format differs from protocol")
        session = db.execute("SELECT session_id FROM archive WHERE singleton=1").fetchone()
        if session is None:
            raise AnchorError("archive has no session")
        head = self._genesis(session[0])
        records = []
        query = "SELECT tick, payload, digest FROM closures"
        parameters = ()
        if through is not None:
            query += " WHERE tick <= ?"
            parameters = (through,)
        for tick, payload, digest in db.execute(query + " ORDER BY tick", parameters):
            closure = self.closure_kind.read(payload)
            if (
                closure.session_id != head.session_id or closure.tick != tick
                or tick != head.tick + 1 or closure.previous_digest != head.digest
            ):
                raise AnchorError("invalid archive closure chain")
            head = closure.reference()
            if digest != head.digest:
                raise AnchorError("archive closure digest mismatch")
            records.append(closure)
        return head, tuple(records)

    def head(self) -> ArchiveHead:
        with self._transaction() as db:
            head, _ = self._chain(db)
            return head

    def current_chain(self, expected: ArchiveHead) -> tuple[Closure, ...]:
        with self._transaction() as db:
            head, chain = self._chain(db)
            if head != expected:
                raise AnchorError("current archive head differs from independently retained head")
            return chain

    def append(self, closure: Closure, *, expected: ArchiveHead) -> ArchiveHead:
        if type(closure) is not self.closure_kind:
            raise AnchorError("closure format differs from archive protocol")
        with self._transaction(write=True) as db:
            head, _ = self._chain(db)
            if head != expected:
                raise AnchorError("current archive head differs from expected append head")
            if closure.session_id != head.session_id:
                raise AnchorError("closure session differs from archive session")
            if closure.tick != head.tick + 1:
                raise AnchorError("closure tick is not the next unfinalized tick")
            if closure.previous_digest != head.digest:
                raise AnchorError("closure predecessor differs from archive head")
            new_head = closure.reference()
            db.execute("INSERT INTO closures VALUES (?, ?, ?)",
                       (closure.tick, closure.payload(), new_head.digest))
            return new_head

    def pinned_chain(self, reference: ArchiveHead) -> tuple[Closure, ...]:
        """Return the verified prefix ending at an independently retained reference."""
        with self._transaction() as db:
            head, chain = self._chain(db, through=reference.tick)
            if head != reference:
                raise AnchorError("archive prefix differs from independently retained reference")
            return chain

    def verify_finalized(self, receipt: Receipt, checkpoint: Checkpoint, reference: ArchiveHead) -> bool:
        return finalized_membership(self.pinned_chain(reference), receipt, checkpoint)


class ArchiveAccess(Protocol):
    def current_chain(self, expected: ArchiveHead) -> tuple[Closure, ...]: ...

    def append(self, closure: Closure, *, expected: ArchiveHead) -> ArchiveHead: ...


class AnchoredAuthority:
    """Single authorized coordinator for the existing authority and independent archive."""

    closure_kind = Closure

    def __init__(self, authority: TemporalAuthority, archive: ArchiveAccess):
        self.authority = authority
        self.archive = archive

    def _issued(self, db: sqlite3.Connection, state: ReferenceState) -> tuple[Receipt, ...]:
        receipts = []
        for commitment, tag in db.execute("""
            SELECT checkpoint_commitment, tag FROM receipts
            WHERE tick=? ORDER BY checkpoint_commitment
        """, (state.tick,)):
            if not is_digest(commitment):
                raise AnchorError("invalid commitment in authority issuance log")
            receipt = self.authority._receipt(state, commitment, tag)
            if not tag_matches(tag, self.authority._mac(b"receipt", receipt.payload())):
                raise AnchorError("invalid tag in authority issuance log")
            receipts.append(receipt)
        return tuple(receipts)

    def _consistent(self, db: sqlite3.Connection, expected: ArchiveHead) -> ReferenceState:
        chain = self.archive.current_chain(expected)
        if expected.session_id != self.authority.session_id:
            raise AnchorError("authority session differs from archive session")
        ticks = [tick for (tick,) in db.execute("SELECT tick FROM states ORDER BY tick")]
        if len(ticks) != expected.tick + 1 or any(tick != i for i, tick in enumerate(ticks, 1)):
            raise AnchorError("authority and archive disagree on progression")
        if db.execute("""
            SELECT 1 FROM receipts LEFT JOIN states USING (tick) WHERE states.tick IS NULL LIMIT 1
        """).fetchone():
            raise AnchorError("issuance log has receipts without an authority state")
        for closure in chain:
            state = self.authority._state(db, closure.tick)
            if (
                state is None or state.status != "closed"
                or state.grid_fingerprint != closure.grid_fingerprint
                or state.timestamp != closure.timestamp or self._issued(db, state) != closure.receipts
            ):
                raise AnchorError("authority history differs from an archived closure")
        return self.authority._active(db)

    def submit(self, checkpoint: Checkpoint, *, expected: ArchiveHead, tick=None) -> Receipt:
        with self.authority._transaction(write=True) as db:
            state = self._consistent(db, expected)
            if tick is not None and (not valid_tick(tick) or tick != state.tick):
                raise AnchorError("requested tick is not the unfinalized active state")
            return self.authority._submit(db, state, checkpoint)

    def verify_provisional(self, receipt: Receipt, checkpoint: Checkpoint, *, expected: ArchiveHead) -> bool:
        with self.authority._transaction() as db:
            state = self._consistent(db, expected)
            return (
                type(receipt.protocol_version) is int and valid_tick(receipt.tick)
                and receipt.checkpoint_commitment == checkpoint_commitment(checkpoint)
                and receipt in self._issued(db, state)
            )

    def advance(self, *, expected: ArchiveHead) -> Closure:
        with self.authority._transaction(write=True) as db:
            state = self._consistent(db, expected)
            closure = self.closure_kind(state.session_id, state.tick, state.grid_fingerprint,
                                        state.timestamp, self._issued(db, state), expected.digest)
            self.archive.append(closure, expected=expected)
            # A failure here leaves a committed closure and blocks further coordinator writes.
            self.authority._advance(db, state)
        return closure


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("authority_database", type=Path)
    parser.add_argument("archive_database", type=Path)
    parser.add_argument("key_file", type=Path)
    args = parser.parse_args()
    try:
        checkpoint = Checkpoint.read(args.checkpoint)
        authority = TemporalAuthority(args.authority_database, args.key_file.read_bytes(), create=True)
        archive = ClosureArchive.create(args.archive_database, authority.session_id)
        coordinator = AnchoredAuthority(authority, archive)
        initial = archive.head()
        receipt = coordinator.submit(checkpoint, expected=initial)
        provisional = coordinator.verify_provisional(receipt, checkpoint, expected=initial)
        closure = coordinator.advance(expected=initial)
        reference = closure.reference()
        print(json.dumps({
            "provisional_before_closure": provisional,
            "finalized_after_closure": archive.verify_finalized(receipt, checkpoint, reference),
            "archive_reference": asdict(reference),
            "closure": {**json.loads(closure.payload()), "digest": reference.digest},
        }, indent=2, sort_keys=True))
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"state anchor: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
