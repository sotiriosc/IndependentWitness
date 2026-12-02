"""Capture, verify, compare, and reconstruct a synthetic witness baseline."""

import argparse
from collections import Counter
from contextlib import closing
import ctypes
from dataclasses import asdict, dataclass, astuple
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from tempfile import TemporaryDirectory
from typing import Callable, Iterable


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


def synthetic_record(transaction_id: str, index: int) -> bytes:
    start = datetime(2020, 1, 1, tzinfo=timezone.utc)
    return canonical_json({
        "transaction_id": transaction_id,
        "source_timestamp": (start + timedelta(seconds=index)).isoformat(),
        "amount_cents": index * 137,
    })


def fixture_records() -> dict[str, bytes]:
    return {
        transaction_id: synthetic_record(transaction_id, index)
        for index, transaction_id in enumerate(TRANSACTION_IDS, start=1)
    }


def write_ledger(path: Path, records: Iterable[bytes]) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN")
        db.execute(
            "CREATE TABLE records (row_id INTEGER PRIMARY KEY, record_bytes BLOB NOT NULL)"
        )
        db.executemany("INSERT INTO records (record_bytes) VALUES (?)", ((raw,) for raw in records))


def generate_fixtures(directory: Path) -> None:
    records = fixture_records()
    directory.mkdir()
    for ledger_id in LEDGER_IDS:
        write_ledger(directory / f"{ledger_id}.sqlite", records.values())


@dataclass(frozen=True)
class SourceRecord:
    row_id: int
    transaction_id: str
    source_timestamp: str
    record_bytes: bytes


def parse_source_record(row_id: int, raw: bytes) -> SourceRecord:
    if not isinstance(raw, bytes):
        raise ValueError("record must be stored as bytes")
    record = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(record, dict) or record.keys() != {
        "transaction_id", "source_timestamp", "amount_cents"
    }:
        raise ValueError("invalid record fields")
    transaction_id = record["transaction_id"]
    timestamp = record["source_timestamp"]
    if not isinstance(transaction_id, str) or not transaction_id or not isinstance(timestamp, str):
        raise ValueError("transaction ID must be a nonempty string and timestamp must be a string")
    if type(record["amount_cents"]) is not int or record["amount_cents"] <= 0:
        raise ValueError("amount_cents must be a positive integer")
    normalized = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
    if datetime.fromisoformat(normalized).utcoffset() is None:
        raise ValueError("source timestamp must include a UTC offset")
    return SourceRecord(row_id, transaction_id, timestamp, raw)


def read_source_rows(
    db: sqlite3.Connection, table: str = "records"
) -> tuple[list[SourceRecord], list[str]]:
    records = []
    errors = []
    for row_id, raw in db.execute(f"SELECT row_id, record_bytes FROM {table} ORDER BY row_id"):
        try:
            records.append(parse_source_record(row_id, raw))
        except (ValueError, RecursionError) as exc:
            errors.append(f"row {row_id}: {exc}")
    return records, errors


def read_source_snapshot(path: Path) -> tuple[list[SourceRecord], list[str]]:
    with closing(read_only(path)) as db:
        db.execute("BEGIN")
        return read_source_rows(db)


def read_baseline(path: Path) -> dict[str, SourceRecord]:
    rows, errors = read_source_snapshot(path)
    if errors:
        raise ValueError(f"{path.name} {errors[0]}")
    records = {}
    for record in rows:
        if record.transaction_id in records:
            raise ValueError(
                f"{path.name} row {record.row_id}: repeated transaction ID {record.transaction_id!r}"
            )
        records[record.transaction_id] = record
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
                record = records[transaction_id]
                captured_at = clock()
                if captured_at.utcoffset() is None:
                    raise ValueError("witness clock must return an offset-aware datetime")
                sequence += 1
                observation = Observation(
                    FORMAT_VERSION, sequence, ledger_id, transaction_id, record.source_timestamp,
                    captured_at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
                    record.record_bytes, previous_digest,
                )
                digest = observation.digest()
                db.execute("INSERT INTO observations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                           (*astuple(observation), digest))
                previous_digest = digest

    checkpoint = Checkpoint(FORMAT_VERSION, sequence, previous_digest)
    verify(witness_path, checkpoint)
    return checkpoint


def verify(witness_path: Path, checkpoint: Checkpoint) -> tuple[Observation, ...]:
    previous_digest = GENESIS_DIGEST
    observations = []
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
            observations.append(observation)
        if len(observations) != checkpoint.entry_count:
            raise ValueError("witness entry count differs from checkpoint")
        if previous_digest != checkpoint.final_digest:
            raise ValueError("witness final digest differs from checkpoint")
    return tuple(observations)


def mutate_fixtures(directory: Path) -> None:
    originals = fixture_records()
    uris = {
        ledger_id: (directory / f"{ledger_id}.sqlite").resolve().as_uri() + "?mode=rw"
        for ledger_id in LEDGER_IDS
    }
    with closing(sqlite3.connect(uris["A"], uri=True)) as db, db:
        db.execute("ATTACH DATABASE ? AS ledger_b", (uris["B"],))
        db.execute("ATTACH DATABASE ? AS ledger_c", (uris["C"],))
        db.execute("BEGIN IMMEDIATE")
        row_ids = {}
        for ledger_id, table in zip(LEDGER_IDS, ("main.records", "ledger_b.records", "ledger_c.records")):
            rows, errors = read_source_rows(db, table)
            contents = {row.transaction_id: row.record_bytes for row in rows}
            if errors or len(rows) != len(originals) or contents != originals:
                raise ValueError(f"{ledger_id}.sqlite must contain the original synthetic fixture")
            row_ids[ledger_id] = {row.transaction_id: row.row_id for row in rows}

        changed_amount = json.loads(originals["TX-011"])
        changed_amount["amount_cents"] += 1
        db.execute("UPDATE main.records SET record_bytes=? WHERE row_id=?",
                   (canonical_json(changed_amount), row_ids["A"]["TX-011"]))
        db.execute("DELETE FROM main.records WHERE row_id=?", (row_ids["A"]["TX-022"],))

        conflict = json.loads(originals["TX-044"])
        conflict["amount_cents"] += 1
        db.executemany("INSERT INTO ledger_b.records (record_bytes) VALUES (?)",
                       ((originals["TX-033"],), (canonical_json(conflict),)))

        changed_time = json.loads(originals["TX-055"])
        changed_time["source_timestamp"] = "2020-01-01T00:10:55+00:00"
        db.execute("UPDATE ledger_c.records SET record_bytes=? WHERE row_id=?",
                   (canonical_json(changed_time), row_ids["C"]["TX-055"]))
        db.execute("INSERT INTO ledger_c.records (record_bytes) VALUES (?)",
                   (synthetic_record("TX-101", 101),))


def compare(directory: Path, witness_path: Path, checkpoint: Checkpoint) -> dict:
    observations = verify(witness_path, checkpoint)
    baselines = {ledger_id: {} for ledger_id in LEDGER_IDS}
    for observation in observations:
        baselines[observation.ledger_id][observation.transaction_id] = observation.record_bytes

    ledgers = []
    findings = []
    for ledger_id, baseline in baselines.items():
        path = directory / f"{ledger_id}.sqlite"
        try:
            records, errors = read_source_snapshot(path)
        except (OSError, sqlite3.Error) as exc:
            records, errors = [], [f"snapshot read failed: {exc}"]
        status = {"ledger_id": ledger_id, "status": "incomplete" if errors else "complete"}
        if errors:
            status["errors"] = errors
        ledgers.append(status)

        current = {}
        for record in records:
            current.setdefault(record.transaction_id, Counter())[record.record_bytes] += 1
        for transaction_id in sorted(baseline.keys() | current.keys()):
            variants = current.get(transaction_id, {})
            row_count = sum(variants.values())
            variant_count = len(variants)
            kinds = []
            if not variants:
                if not errors:
                    kinds.append("deleted")
            elif transaction_id not in baseline:
                kinds.append("unexpected")
            elif baseline[transaction_id] not in variants:
                kinds.append("modified")
            if row_count > variant_count:
                kinds.append("duplicate")
            if variant_count > 1:
                kinds.append("conflict")
            for kind in kinds:
                findings.append({
                    "kind": kind,
                    "ledger_id": ledger_id,
                    "transaction_id": transaction_id,
                    "row_count": row_count,
                    "variant_count": variant_count,
                })
    return {"ledgers": ledgers, "findings": findings}


def publish_directory(staged: Path, destination: Path) -> None:
    # Linux rename without replacement also rejects an empty directory created during staging.
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError as exc:
        raise OSError("atomic reconstruction publication requires Linux renameat2") from exc
    rename.argtypes = (
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
    )
    rename.restype = ctypes.c_int
    at_fdcwd = -100
    rename_noreplace = 1
    if rename(at_fdcwd, os.fsencode(staged), at_fdcwd, os.fsencode(destination), rename_noreplace):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), destination)


def reconstruct(witness_path: Path, checkpoint: Checkpoint, destination: Path) -> None:
    observations = verify(witness_path, checkpoint)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"output destination already exists: {destination}")

    ledgers = {ledger_id: [] for ledger_id in LEDGER_IDS}
    for observation in observations:
        if observation.ledger_id not in ledgers:
            raise ValueError(f"unexpected witness ledger: {observation.ledger_id!r}")
        ledgers[observation.ledger_id].append(observation)
    records_per_ledger = checkpoint.entry_count // len(ledgers)
    if any(len(records) != records_per_ledger for records in ledgers.values()):
        raise ValueError(f"expected {records_per_ledger} verified records in each ledger")

    manifest = {"checkpoint": asdict(checkpoint), "ledgers": []}
    with TemporaryDirectory(prefix=".independent-witness-", dir=destination.parent) as temporary:
        staged = Path(temporary)
        for ledger_id, records in ledgers.items():
            path = staged / f"{ledger_id}.sqlite"
            originals = [observation.record_bytes for observation in records]
            write_ledger(path, originals)
            with closing(read_only(path)) as db:
                recovered = [raw for (raw,) in db.execute(
                    "SELECT record_bytes FROM records ORDER BY row_id"
                )]
            if recovered != originals:
                raise ValueError(f"reconstructed {path.name} does not match the verified observations")

            manifest["ledgers"].append({
                "ledger_id": ledger_id,
                "database": path.name,
                "record_count": len(records),
                "records": [
                    {
                        "transaction_id": observation.transaction_id,
                        "witness_sequence": observation.sequence,
                        "source_timestamp": observation.source_timestamp,
                        "capture_timestamp": observation.capture_timestamp,
                        "record_sha256": sha256(observation.record_bytes).hexdigest(),
                    }
                    for observation in records
                ],
            })
        (staged / "manifest.json").write_bytes(canonical_json(manifest) + b"\n")
        publish_directory(staged, destination)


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
    mutate_parser = commands.add_parser("mutate", help="apply the six controlled fixture changes")
    mutate_parser.add_argument("source_directory", type=Path)
    compare_parser = commands.add_parser("compare", help="report differences from verified observations")
    compare_parser.add_argument("source_directory", type=Path)
    compare_parser.add_argument("witness_database", type=Path)
    compare_parser.add_argument("checkpoint", type=Path)
    reconstruct_parser = commands.add_parser("reconstruct", help="recover ledgers from a verified witness")
    reconstruct_parser.add_argument("witness_database", type=Path)
    reconstruct_parser.add_argument("checkpoint", type=Path)
    reconstruct_parser.add_argument("output_directory", type=Path)
    args = parser.parse_args()

    try:
        if args.command == "fixtures":
            generate_fixtures(args.source_directory)
        elif args.command == "capture":
            checkpoint = capture(args.source_directory, args.witness_database)
            print(canonical_json(asdict(checkpoint)).decode("utf-8"))
        elif args.command == "mutate":
            mutate_fixtures(args.source_directory)
        elif args.command == "compare":
            checkpoint = Checkpoint.read(args.checkpoint)
            report = compare(args.source_directory, args.witness_database, checkpoint)
            print(canonical_json(report).decode("utf-8"))
        elif args.command == "reconstruct":
            checkpoint = Checkpoint.read(args.checkpoint)
            reconstruct(args.witness_database, checkpoint, args.output_directory)
            print(f"Reconstructed {checkpoint.entry_count} records in {args.output_directory}.")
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
