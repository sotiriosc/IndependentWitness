"""Create, capture, and verify the local synthetic witness baseline."""

import argparse
from contextlib import closing
from dataclasses import asdict, dataclass, astuple
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import Callable


FORMAT_VERSION = 1
LEDGER_IDS = ("A", "B", "C")
TRANSACTION_IDS = tuple(f"TX-{number:03d}" for number in range(1, 101))
ENTRY_COUNT = len(LEDGER_IDS) * len(TRANSACTION_IDS)
GENESIS_DIGEST = "0" * 64


def canonical_json(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":")
    ).encode("utf-8")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"repeated JSON key {key!r}")
        result[key] = value
    return result


@dataclass(frozen=True)
class Observation:
    version: int
    sequence: int
    ledger_id: str
    transaction_id: str
    source_timestamp: str
    capture_timestamp: str
    record_bytes: bytes
    previous_digest: str

    def digest(self) -> str:
        envelope = asdict(self)
        envelope["record_bytes"] = self.record_bytes.hex()
        return sha256(canonical_json(envelope)).hexdigest()


@dataclass(frozen=True)
class Checkpoint:
    version: int
    entry_count: int
    final_digest: str

    def __post_init__(self):
        if type(self.version) is not int or self.version != FORMAT_VERSION:
            raise ValueError("unsupported checkpoint version")
        if type(self.entry_count) is not int or self.entry_count != ENTRY_COUNT:
            raise ValueError(f"checkpoint must cover {ENTRY_COUNT} observations")
        if not isinstance(self.final_digest, str) or not re.fullmatch(
            r"[0-9a-f]{64}", self.final_digest
        ):
            raise ValueError("checkpoint digest must be 64 lowercase hexadecimal characters")

    @classmethod
    def read(cls, path: Path) -> "Checkpoint":
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        if not isinstance(data, dict) or data.keys() != {
            "version", "entry_count", "final_digest"
        }:
            raise ValueError("invalid checkpoint fields")
        return cls(**data)


def read_only(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro")


def generate_fixtures(directory: Path) -> None:
    start = datetime(2020, 1, 1, tzinfo=timezone.utc)
    records = [
        canonical_json({
            "transaction_id": transaction_id,
            "source_timestamp": (start + timedelta(seconds=index)).isoformat(),
            "amount_cents": index * 137,
        })
        for index, transaction_id in enumerate(TRANSACTION_IDS, start=1)
    ]

    directory.mkdir()
    for ledger_id in LEDGER_IDS:
        with closing(sqlite3.connect(directory / f"{ledger_id}.sqlite")) as db, db:
            db.execute("BEGIN")
            db.execute(
                "CREATE TABLE records (row_id INTEGER PRIMARY KEY, record_bytes BLOB NOT NULL)"
            )
            db.executemany("INSERT INTO records (record_bytes) VALUES (?)", ((r,) for r in records))


def read_baseline(path: Path) -> dict[str, tuple[bytes, str]]:
    records = {}
    with closing(read_only(path)) as db:
        db.execute("BEGIN")
        for row_id, raw in db.execute("SELECT row_id, record_bytes FROM records"):
            try:
                if not isinstance(raw, bytes):
                    raise ValueError("record must be stored as bytes")
                record = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
                if not isinstance(record, dict) or record.keys() != {
                    "transaction_id", "source_timestamp", "amount_cents"
                }:
                    raise ValueError("invalid record fields")
                transaction_id = record["transaction_id"]
                timestamp = record["source_timestamp"]
                if not isinstance(transaction_id, str) or not isinstance(timestamp, str):
                    raise ValueError("transaction ID and source timestamp must be strings")
                if type(record["amount_cents"]) is not int or record["amount_cents"] <= 0:
                    raise ValueError("amount_cents must be a positive integer")
                normalized = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
                if datetime.fromisoformat(normalized).utcoffset() is None:
                    raise ValueError("source timestamp must include a UTC offset")
                if transaction_id in records:
                    raise ValueError(f"repeated transaction ID {transaction_id!r}")
            except ValueError as exc:
                raise ValueError(f"{path.name} row {row_id}: {exc}") from exc
            records[transaction_id] = (raw, timestamp)
    if records.keys() != set(TRANSACTION_IDS):
        raise ValueError(f"{path.name} must contain exactly TX-001 through TX-100")
    return records


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def capture(
    directory: Path, witness_path: Path, clock: Callable[[], datetime] = utc_now
) -> Checkpoint:
    sources = [(ledger_id, directory / f"{ledger_id}.sqlite") for ledger_id in LEDGER_IDS]
    for _, source in sources:
        if witness_path.resolve() == source.resolve() or (
            witness_path.exists() and source.exists() and witness_path.samefile(source)
        ):
            raise ValueError("witness database must be separate from the source ledgers")

    sequence = 0
    previous_digest = GENESIS_DIGEST
    with closing(sqlite3.connect(witness_path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""
            CREATE TABLE observations (
                version INTEGER NOT NULL,
                sequence INTEGER PRIMARY KEY,
                ledger_id TEXT NOT NULL,
                transaction_id TEXT NOT NULL,
                source_timestamp TEXT NOT NULL,
                capture_timestamp TEXT NOT NULL,
                record_bytes BLOB NOT NULL,
                previous_digest TEXT NOT NULL,
                digest TEXT NOT NULL
            )
        """)
        for ledger_id, source in sources:
            records = read_baseline(source)
            for transaction_id in TRANSACTION_IDS:
                raw, source_timestamp = records[transaction_id]
                captured_at = clock()
                if captured_at.utcoffset() is None:
                    raise ValueError("witness clock must return an offset-aware datetime")
                sequence += 1
                observation = Observation(
                    FORMAT_VERSION, sequence, ledger_id, transaction_id, source_timestamp,
                    captured_at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
                    raw, previous_digest,
                )
                digest = observation.digest()
                db.execute("INSERT INTO observations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (*astuple(observation), digest))
                previous_digest = digest

    checkpoint = Checkpoint(FORMAT_VERSION, sequence, previous_digest)
    verify(witness_path, checkpoint)
    return checkpoint


def verify(witness_path: Path, checkpoint: Checkpoint) -> None:
    previous_digest = GENESIS_DIGEST
    count = 0
    with closing(read_only(witness_path)) as db:
        db.execute("BEGIN")
        rows = db.execute("""
            SELECT version, sequence, ledger_id, transaction_id, source_timestamp,
                   capture_timestamp, record_bytes, previous_digest, digest
            FROM observations ORDER BY sequence
        """)
        for count, row in enumerate(rows, start=1):
            observation = Observation(*row[:-1])
            stored_digest = row[-1]
            if observation.sequence != count or type(observation.sequence) is not int:
                raise ValueError(f"noncontiguous witness sequence at entry {count}")
            if observation.version != checkpoint.version or type(observation.version) is not int:
                raise ValueError(f"unsupported witness version at entry {count}")
            if observation.previous_digest != previous_digest:
                raise ValueError(f"previous digest mismatch at entry {count}")
            if not isinstance(observation.record_bytes, bytes) or not all(
                isinstance(value, str) for value in (
                    observation.ledger_id, observation.transaction_id,
                    observation.source_timestamp, observation.capture_timestamp,
                )
            ):
                raise ValueError(f"invalid observation fields at entry {count}")
            previous_digest = observation.digest()
            if stored_digest != previous_digest:
                raise ValueError(f"observation digest mismatch at entry {count}")
    if count != checkpoint.entry_count:
        raise ValueError("witness entry count differs from checkpoint")
    if previous_digest != checkpoint.final_digest:
        raise ValueError("witness final digest differs from checkpoint")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    fixtures_parser = commands.add_parser("fixtures", help="generate three synthetic ledgers")
    fixtures_parser.add_argument("source_directory", type=Path)
    capture_parser = commands.add_parser("capture", help="capture once and print the checkpoint")
    capture_parser.add_argument("source_directory", type=Path)
    capture_parser.add_argument("witness_database", type=Path)
    verify_parser = commands.add_parser("verify", help="verify using a retained checkpoint file")
    verify_parser.add_argument("witness_database", type=Path)
    verify_parser.add_argument("checkpoint", type=Path)
    args = parser.parse_args()

    try:
        if args.command == "fixtures":
            generate_fixtures(args.source_directory)
        elif args.command == "capture":
            checkpoint = capture(args.source_directory, args.witness_database)
            print(canonical_json(asdict(checkpoint)).decode("utf-8"))
        else:
            checkpoint = Checkpoint.read(args.checkpoint)
            verify(args.witness_database, checkpoint)
            print(f"Verified {checkpoint.entry_count} observations against the supplied checkpoint.")
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"{args.command}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
