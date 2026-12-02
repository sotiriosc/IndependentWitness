from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from independent_witness import Checkpoint, capture, generate_fixtures, read_only, verify


SCRIPT = Path(__file__).resolve().parents[1] / "independent_witness.py"
FIXED_TIME = datetime(2024, 1, 1, tzinfo=timezone.utc)


def baseline_clock():
    return FIXED_TIME


def reference_digest(row):
    version, sequence, ledger, transaction, source, captured, raw, previous = row
    envelope = {
        "version": version,
        "sequence": sequence,
        "ledger_id": ledger,
        "transaction_id": transaction,
        "source_timestamp": source,
        "capture_timestamp": captured,
        "record_bytes": raw.hex(),
        "previous_digest": previous,
    }
    serialized = json.dumps(envelope, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return sha256(serialized.encode("utf-8")).hexdigest()


class WitnessTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.sources = self.root / "sources"
        self.witness = self.root / "witness.sqlite"
        self.retained = self.root / "retained.json"
        generate_fixtures(self.sources)

    def query(self, path, sql, parameters=()):
        with closing(sqlite3.connect(path)) as db, db:
            return db.execute(sql, parameters).fetchall()

    def cli(self, *arguments):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, arguments)],
            capture_output=True, text=True, check=False,
        )

    def capture_baseline(self):
        return capture(self.sources, self.witness, clock=baseline_clock)

    def assert_rolled_back(self):
        tables = self.query(self.witness, "SELECT name FROM sqlite_master WHERE type='table'")
        self.assertEqual(tables, [])

    def test_fixtures_are_deterministic_and_replicated(self):
        second_run = self.root / "second"
        generate_fixtures(second_run)
        originals = self.query(self.sources / "A.sqlite", "SELECT record_bytes FROM records ORDER BY row_id")
        self.assertEqual(len(originals), 100)
        self.assertEqual(
            [json.loads(raw)["transaction_id"] for (raw,) in originals],
            [f"TX-{number:03d}" for number in range(1, 101)],
        )
        for directory in (self.sources, second_run):
            for ledger in "ABC":
                with self.subTest(directory=directory.name, ledger=ledger):
                    self.assertEqual(self.query(
                        directory / f"{ledger}.sqlite",
                        "SELECT record_bytes FROM records ORDER BY row_id",
                    ), originals)

    def test_source_connections_are_read_only(self):
        with closing(read_only(self.sources / "A.sqlite")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM records").fetchone(), (100,))
            with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                db.execute("DELETE FROM records")
        missing = self.sources / "missing.sqlite"
        with self.assertRaises(sqlite3.OperationalError):
            read_only(missing)
        self.assertFalse(missing.exists())

    def test_clean_capture_preserves_bytes_timestamps_and_canonical_chain(self):
        raw = (
            b'{ "source_timestamp": "2020-01-01T01:00:01.000+01:00", '
            b'"amount_cents": 137, "transaction_id": "TX-001" }\n'
        )
        self.query(self.sources / "B.sqlite",
                   "UPDATE records SET record_bytes=? WHERE row_id=1", (raw,))
        checkpoint = self.capture_baseline()
        verify(self.witness, checkpoint)
        self.assertEqual((checkpoint.version, checkpoint.entry_count), (1, 300))
        rows = self.query(self.witness, "SELECT * FROM observations ORDER BY sequence")
        originals = [
            (ledger, original)
            for ledger in "ABC"
            for (original,) in self.query(
                self.sources / f"{ledger}.sqlite", "SELECT record_bytes FROM records ORDER BY row_id"
            )
        ]
        self.assertEqual(len(rows), 300)
        self.assertEqual([row[6] for row in rows].count(raw), 1)
        previous = "0" * 64
        for sequence, ((ledger, original), row) in enumerate(zip(originals, rows), 1):
            content = json.loads(original)
            self.assertEqual(row[:-1], (
                1, sequence, ledger, content["transaction_id"], content["source_timestamp"],
                "2024-01-01T00:00:00.000000+00:00", original, previous,
            ))
            previous = reference_digest(row[:-1])
            self.assertEqual(row[-1], previous)
        self.assertEqual(checkpoint.final_digest, previous)

    def test_malformed_baseline_does_not_emit_a_checkpoint(self):
        self.query(self.sources / "B.sqlite", "UPDATE records SET record_bytes=? WHERE row_id=1",
                   (b"{invalid json",))
        result = self.cli("capture", self.sources, self.witness)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("B.sqlite row 1", result.stderr)
        self.assert_rolled_back()

    def test_incomplete_baseline_is_rejected(self):
        self.query(self.sources / "C.sqlite", "DELETE FROM records WHERE row_id=100")
        with self.assertRaisesRegex(ValueError, "exactly TX-001 through TX-100"):
            self.capture_baseline()
        self.assert_rolled_back()

    def test_repeated_transaction_id_is_rejected(self):
        self.query(self.sources / "C.sqlite", """
            UPDATE records SET record_bytes=(SELECT record_bytes FROM records WHERE row_id=1)
            WHERE row_id=100
        """)
        with self.assertRaisesRegex(ValueError, "repeated transaction ID"):
            self.capture_baseline()
        self.assert_rolled_back()

    def test_missing_source_is_not_created(self):
        missing_source = self.sources / "C.sqlite"
        missing_source.unlink()
        with self.assertRaises(sqlite3.OperationalError):
            self.capture_baseline()
        self.assertFalse(missing_source.exists())
        self.assert_rolled_back()

    def test_witness_cannot_share_a_source_file(self):
        self.witness.hardlink_to(self.sources / "B.sqlite")
        with self.assertRaisesRegex(ValueError, "separate"):
            self.capture_baseline()
        self.assertEqual(self.query(self.witness, "SELECT count(*) FROM records"), [(100,)])

    def test_interruption_rolls_back_and_capture_can_retry(self):
        def failing_clock():
            nonlocal calls
            calls += 1
            if calls == 151:
                self.assert_rolled_back()
                raise KeyboardInterrupt
            return FIXED_TIME

        calls = 0
        with self.assertRaises(KeyboardInterrupt):
            capture(self.sources, self.witness, clock=failing_clock)
        self.assertEqual(calls, 151)
        self.assert_rolled_back()
        verify(self.witness, self.capture_baseline())

    def test_failed_postcommit_check_does_not_emit_a_checkpoint(self):
        with patch("independent_witness.verify", side_effect=ValueError("postcommit mismatch")):
            with self.assertRaisesRegex(ValueError, "postcommit mismatch"):
                self.capture_baseline()
        self.assertEqual(self.query(self.witness, "SELECT count(*) FROM observations"), [(300,)])

    def test_completed_witness_cannot_be_overwritten(self):
        checkpoint = self.capture_baseline()
        retry = self.cli("capture", self.sources, self.witness)
        self.assertEqual(retry.returncode, 1)
        self.assertEqual(retry.stdout, "")
        verify(self.witness, checkpoint)

    def test_modified_entry_is_rejected(self):
        checkpoint = self.capture_baseline()
        self.query(self.witness, "UPDATE observations SET record_bytes=? WHERE sequence=100",
                   (b"changed",))
        with self.assertRaisesRegex(ValueError, "observation digest mismatch"):
            verify(self.witness, checkpoint)

    def test_missing_interior_entry_is_rejected(self):
        checkpoint = self.capture_baseline()
        self.query(self.witness, "DELETE FROM observations WHERE sequence=100")
        with self.assertRaisesRegex(ValueError, "noncontiguous"):
            verify(self.witness, checkpoint)

    def test_inserted_entry_is_rejected(self):
        checkpoint = self.capture_baseline()
        row = list(self.query(self.witness, "SELECT * FROM observations WHERE sequence=300")[0])
        row[1] = 301
        row[7] = checkpoint.final_digest
        row[8] = reference_digest(row[:-1])
        self.query(self.witness, "INSERT INTO observations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", row)
        with self.assertRaisesRegex(ValueError, "entry count differs"):
            verify(self.witness, checkpoint)

    def test_reordered_entries_are_rejected(self):
        checkpoint = self.capture_baseline()
        self.query(self.witness, "UPDATE observations SET sequence=0 WHERE sequence=1")
        self.query(self.witness, "UPDATE observations SET sequence=1 WHERE sequence=2")
        self.query(self.witness, "UPDATE observations SET sequence=2 WHERE sequence=0")
        with self.assertRaisesRegex(ValueError, "previous digest mismatch"):
            verify(self.witness, checkpoint)

    def test_truncated_chain_is_rejected(self):
        checkpoint = self.capture_baseline()
        self.query(self.witness, "DELETE FROM observations WHERE sequence > 290")
        with self.assertRaisesRegex(ValueError, "entry count differs"):
            verify(self.witness, checkpoint)

    def test_missing_checkpoint_is_rejected(self):
        self.capture_baseline()
        result = self.cli("verify", self.witness, self.retained)
        self.assertEqual(result.returncode, 1)
        self.assertIn("retained.json", result.stderr)
        self.assertFalse(self.retained.exists())
        self.assertEqual(self.cli("verify", self.witness).returncode, 2)

    def test_incorrect_checkpoint_is_rejected(self):
        checkpoint = self.capture_baseline()
        for change in (
            {"version": 2},
            {"version": True},
            {"entry_count": 299},
            {"final_digest": "not-a-digest"},
            {"final_digest": "0" * 64},
        ):
            with self.subTest(change=change):
                data = {**vars(checkpoint), **change}
                self.retained.write_text(json.dumps(data), encoding="utf-8")
                self.assertEqual(self.cli("verify", self.witness, self.retained).returncode, 1)

    def test_fully_recomputed_chain_is_rejected_by_original_checkpoint(self):
        checkpoint = self.capture_baseline()
        previous = "0" * 64
        with closing(sqlite3.connect(self.witness)) as db, db:
            rows = db.execute("SELECT * FROM observations ORDER BY sequence").fetchall()
            for row in rows:
                fields = list(row[:-1])
                if fields[1] == 55:
                    fields[6] = fields[6].replace(b'"amount_cents":7535', b'"amount_cents":8888')
                    self.assertNotEqual(fields[6], row[6])
                fields[7] = previous
                rewritten_digest = reference_digest(fields)
                db.execute("""
                    UPDATE observations SET record_bytes=?, previous_digest=?, digest=?
                    WHERE sequence=?
                """, (fields[6], previous, rewritten_digest, fields[1]))
                previous = rewritten_digest
        verify(self.witness, replace(checkpoint, final_digest=previous))
        with self.assertRaisesRegex(ValueError, "final digest differs"):
            verify(self.witness, checkpoint)

    def test_backward_clock_movement_preserves_ingestion_order(self):
        timestamps = [FIXED_TIME + timedelta(seconds=i) for i in range(300)]
        timestamps[100] = FIXED_TIME - timedelta(seconds=10)
        clock = iter(timestamps)
        checkpoint = capture(self.sources, self.witness, clock=lambda: next(clock))
        verify(self.witness, checkpoint)
        rows = self.query(self.witness, """
            SELECT sequence, ledger_id, transaction_id, capture_timestamp
            FROM observations ORDER BY sequence
        """)
        self.assertEqual([row[0] for row in rows], list(range(1, 301)))
        self.assertEqual(rows[99][1:3], ("A", "TX-100"))
        self.assertEqual(rows[100][1:3], ("B", "TX-001"))
        self.assertLess(rows[100][3], rows[99][3])
        self.assertEqual([datetime.fromisoformat(row[3]) for row in rows], timestamps)

    def test_cli_runs_fixture_capture_and_verification_in_separate_processes(self):
        sources = self.root / "cli-sources"
        result = self.cli("fixtures", sources)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.cli("capture", sources, self.witness)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.retained.write_text(result.stdout, encoding="utf-8")
        checkpoint = Checkpoint.read(self.retained)
        self.assertEqual(checkpoint.entry_count, 300)
        result = self.cli("verify", self.witness, self.retained)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Verified 300 observations", result.stdout)


if __name__ == "__main__":
    unittest.main()
