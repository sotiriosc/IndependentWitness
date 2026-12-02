"""Run a local random reference field and checkpoint receipt experiment."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import sys

from independent_witness import Checkpoint, canonical_json, read_only, utc_now


PROTOCOL_VERSION = 1
GRID_BYTES = 8 * 8 * 3
DOMAIN = b"IndependentWitness/temporal-reference/v1/"
MAX_TICK = 2**63 - 1
REFERENCE_SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE authority (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    session_id TEXT NOT NULL,
    key_check TEXT NOT NULL
);
CREATE TABLE states (
    tick INTEGER PRIMARY KEY CHECK (tick > 0),
    grid BLOB NOT NULL CHECK (length(grid) = 192),
    timestamp TEXT NOT NULL,
    grid_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'closed')),
    tag TEXT NOT NULL
);
CREATE UNIQUE INDEX one_active_state ON states(status) WHERE status = 'active';
"""
SCHEMA = REFERENCE_SCHEMA + """
CREATE TABLE receipts (
    tick INTEGER NOT NULL REFERENCES states(tick),
    checkpoint_commitment TEXT NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY (tick, checkpoint_commitment)
);
"""


def tagged_bytes(purpose: bytes, value: dict) -> bytes:
    return DOMAIN + purpose + b"\0" + canonical_json(value)


def checkpoint_commitment(checkpoint: Checkpoint) -> str:
    return sha256(tagged_bytes(b"checkpoint", asdict(checkpoint))).hexdigest()


def tag_matches(actual: str, expected: str) -> bool:
    return (
        isinstance(actual, str)
        and re.fullmatch(r"[0-9a-f]{64}", actual) is not None
        and hmac.compare_digest(actual, expected)
    )


def valid_tick(tick: int) -> bool:
    return type(tick) is int and 1 <= tick <= MAX_TICK


@dataclass(frozen=True)
class ReferenceState:
    session_id: str
    tick: int
    grid: bytes
    timestamp: str
    grid_fingerprint: str
    status: str


@dataclass(frozen=True)
class Receipt:
    protocol_version: int
    session_id: str
    tick: int
    grid_fingerprint: str
    checkpoint_commitment: str
    tag: str

    def payload(self) -> dict:
        payload = asdict(self)
        del payload["tag"]
        return payload


class TemporalAuthority:
    """One authority session, backed by a separate SQLite database and caller-held key."""

    storage_version = 0
    schema = SCHEMA

    def __init__(
        self, path: Path, key: bytes, *, create=False, random_bytes=None,
        clock=utc_now,
    ):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("authority key must contain at least 32 bytes")
        self._path = path
        self._key = key
        self._random_bytes = secrets.token_bytes if random_bytes is None else random_bytes
        self._clock = clock
        if create:
            self._session_id = secrets.token_hex(16)
            state = self._new_state(1)
            path.touch(exist_ok=False, mode=0o600)
            with closing(self._writer()) as db, db:
                db.executescript(self.schema)
                db.execute("INSERT INTO authority VALUES (1, ?, ?)",
                           (self.session_id, self._key_check(self.session_id)))
                self._insert_state(db, state)
                if self.storage_version:
                    db.execute(f"PRAGMA user_version={self.storage_version}")
        else:
            with closing(read_only(path)) as db:
                self._session_id = self._load_session(db)

    @property
    def session_id(self) -> str:
        return self._session_id

    def _mac(self, purpose: bytes, payload: dict) -> str:
        return hmac.digest(self._key, tagged_bytes(purpose, payload), "sha256").hex()

    def _key_check(self, session_id: str) -> str:
        return self._mac(b"session", {"session_id": session_id})

    def _load_session(self, db: sqlite3.Connection) -> str:
        version, = db.execute("PRAGMA user_version").fetchone()
        if version != self.storage_version:
            raise ValueError("authority storage format differs from protocol")
        row = db.execute("SELECT session_id, key_check FROM authority WHERE singleton=1").fetchone()
        if row is None or not isinstance(row[0], str) or not tag_matches(row[1], self._key_check(row[0])):
            raise ValueError("authority session or key does not match")
        return row[0]

    def _writer(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path.resolve().as_uri() + "?mode=rw", uri=True)

    @contextmanager
    def _transaction(self, *, write=False):
        db = self._writer() if write else read_only(self._path)
        with closing(db), db:
            if write:
                db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if self._load_session(db) != self.session_id:
                raise ValueError("authority session changed")
            yield db

    def _new_state(self, tick: int) -> ReferenceState:
        grid = self._random_bytes(GRID_BYTES)
        if not isinstance(grid, bytes) or len(grid) != GRID_BYTES:
            raise ValueError("random source must return exactly 192 bytes")
        timestamp = self._clock()
        if timestamp.utcoffset() is None:
            raise ValueError("clock must return an offset-aware datetime")
        return ReferenceState(
            self.session_id, tick, grid, timestamp.isoformat(timespec="microseconds"),
            sha256(grid).hexdigest(), "active",
        )

    def _state_tag(self, state: ReferenceState) -> str:
        return self._mac(b"state", {
            "session_id": state.session_id, "tick": state.tick, "timestamp": state.timestamp,
            "grid_fingerprint": state.grid_fingerprint, "status": state.status,
        })

    def _insert_state(self, db: sqlite3.Connection, state: ReferenceState) -> None:
        db.execute("INSERT INTO states VALUES (?, ?, ?, ?, ?, ?)", (
            state.tick, state.grid, state.timestamp, state.grid_fingerprint,
            state.status, self._state_tag(state),
        ))

    def _state(self, db: sqlite3.Connection, tick: int | None) -> ReferenceState | None:
        columns = "SELECT tick, grid, timestamp, grid_fingerprint, status, tag FROM states"
        if tick is None:
            row = db.execute(columns + " ORDER BY tick DESC LIMIT 1").fetchone()
        else:
            row = db.execute(columns + " WHERE tick=?", (tick,)).fetchone()
        if row is None:
            return None
        state = ReferenceState(self.session_id, *row[:-1])
        if (
            not isinstance(state.grid, bytes) or len(state.grid) != GRID_BYTES
            or not isinstance(state.timestamp, str) or state.status not in ("active", "closed")
            or state.grid_fingerprint != sha256(state.grid).hexdigest()
            or not tag_matches(row[-1], self._state_tag(state))
        ):
            raise ValueError("stored reference state failed authentication")
        return state

    def _active(self, db: sqlite3.Connection) -> ReferenceState:
        state = self._state(db, None)
        if state is None or state.status != "active":
            raise ValueError("authority has no active latest state")
        return state

    def state(self, tick: int | None = None) -> ReferenceState | None:
        """Look up the active state or a historical tick. Future ticks contain no data."""
        if tick is not None and not valid_tick(tick):
            raise ValueError("tick is outside the supported integer range")
        with self._transaction() as db:
            return self._active(db) if tick is None else self._state(db, tick)

    def advance(self) -> ReferenceState:
        with self._transaction(write=True) as db:
            return self._advance(db, self._active(db))

    def _advance(self, db: sqlite3.Connection, state: ReferenceState) -> ReferenceState:
        closed = replace(state, status="closed")
        if closed.tick == MAX_TICK:
            raise ValueError("maximum authority tick reached")
        db.execute("UPDATE states SET status=?, tag=? WHERE tick=?",
                   (closed.status, self._state_tag(closed), closed.tick))
        active = self._new_state(closed.tick + 1)
        self._insert_state(db, active)
        return active

    def _receipt(self, state: ReferenceState, commitment: str, tag: str = "") -> Receipt:
        return Receipt(PROTOCOL_VERSION, self.session_id, state.tick, state.grid_fingerprint,
                       commitment, tag)

    def submit(self, checkpoint: Checkpoint, *, tick: int | None = None) -> Receipt:
        """Bind a commitment to the authority-selected active state."""
        with self._transaction(write=True) as db:
            state = self._active(db)
            if tick is not None and (type(tick) is not int or tick != state.tick):
                raise ValueError("requested tick is not the active state")
            return self._submit(db, state, checkpoint)

    def _submit(self, db: sqlite3.Connection, state: ReferenceState, checkpoint: Checkpoint) -> Receipt:
        commitment = checkpoint_commitment(checkpoint)
        receipt = self._receipt(state, commitment)
        receipt = replace(receipt, tag=self._mac(b"receipt", receipt.payload()))
        result = db.execute("""
            INSERT INTO receipts VALUES (?, ?, ?)
            ON CONFLICT(tick, checkpoint_commitment) DO NOTHING
        """, (receipt.tick, commitment, receipt.tag))
        if result.rowcount != 1:
            raise ValueError("checkpoint already submitted in this state")
        return receipt

    def authenticate(self, receipt: Receipt, checkpoint: Checkpoint) -> bool:
        """Check a historical or current receipt without accepting a new submission."""
        if (
            type(receipt.protocol_version) is not int or receipt.protocol_version != PROTOCOL_VERSION
            or receipt.session_id != self.session_id
            or not valid_tick(receipt.tick)
            or not isinstance(receipt.grid_fingerprint, str)
            or receipt.checkpoint_commitment != checkpoint_commitment(checkpoint)
            or not tag_matches(receipt.tag, self._mac(b"receipt", receipt.payload()))
        ):
            return False
        state = self.state(receipt.tick)
        return state is not None and receipt.grid_fingerprint == state.grid_fingerprint

    def issued_receipt(self, tick: int, checkpoint: Checkpoint) -> Receipt | None:
        if not valid_tick(tick):
            raise ValueError("tick is outside the supported integer range")
        commitment = checkpoint_commitment(checkpoint)
        with self._transaction() as db:
            state = self._state(db, tick)
            if state is None:
                return None
            row = db.execute(
                "SELECT tag FROM receipts WHERE tick=? AND checkpoint_commitment=?", (tick, commitment)
            ).fetchone()
            if row is None:
                return None
            receipt = self._receipt(state, commitment, row[0])
            if not tag_matches(receipt.tag, self._mac(b"receipt", receipt.payload())):
                raise ValueError("stored receipt failed authentication")
            return receipt


def demonstrate(authority: TemporalAuthority, checkpoint: Checkpoint) -> dict:
    state = authority.state()
    original_receipt = authority.submit(checkpoint)
    authority.advance()
    replacement_digit = "1" if checkpoint.final_digest[0] == "0" else "0"
    alternate = replace(checkpoint, final_digest=replacement_digit + checkpoint.final_digest[1:])
    historical = authority.state(state.tick)

    # The controls accept a historical timestamp or grid without examining the checkpoint.
    a_claim = {"commitment": checkpoint_commitment(alternate), "timestamp": state.timestamp}
    b_claim = {**a_claim, "tick": state.tick, "grid": state.grid}
    a_accepted = a_claim["timestamp"] == historical.timestamp
    b_accepted = b_claim["timestamp"] == historical.timestamp and b_claim["grid"] == historical.grid

    closed_rejected = False
    try:
        authority.submit(alternate, tick=state.tick)
    except ValueError as exc:
        if str(exc) != "requested tick is not the active state":
            raise
        closed_rejected = True
    later_receipt = authority.submit(alternate)
    return {
        "A_self_reported_timestamp": {"alternate_claim_accepted": a_accepted},
        "B_grid_lookup_without_binding": {"copied_grid_claim_accepted": b_accepted},
        "C_authenticated_binding": {
            "original_historical_receipt_valid": authority.authenticate(original_receipt, checkpoint),
            "original_receipt_valid_for_alternate": authority.authenticate(original_receipt, alternate),
            "closed_state_submission_rejected": closed_rejected,
            "alternate_receipt_tick": later_receipt.tick,
        },
        "grid_state": {**asdict(historical), "grid": [
            [historical.grid[offset:offset + 3].hex() for offset in range(row, row + 24, 3)]
            for row in range(0, GRID_BYTES, 24)
        ]},
        "receipt": asdict(original_receipt),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path, help="existing witness checkpoint JSON")
    parser.add_argument("authority_database", type=Path, help="new SQLite database for the demo")
    parser.add_argument("key_file", type=Path, help="external binary authority key")
    args = parser.parse_args()
    try:
        checkpoint = Checkpoint.read(args.checkpoint)
        authority = TemporalAuthority(args.authority_database, args.key_file.read_bytes(), create=True)
        print(json.dumps(demonstrate(authority, checkpoint), indent=2, sort_keys=True))
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"temporal reference: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
