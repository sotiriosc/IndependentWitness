from contextlib import closing
from dataclasses import FrozenInstanceError, asdict
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from independent_witness import capture, compare, generate_fixtures, mutate_fixtures, verify


SCRIPT = Path(__file__).resolve().parents[1] / "independent_witness.py"


class DiscrepancyTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.sources = self.root / "sources"
        self.witness = self.root / "witness.sqlite"
        self.retained = self.root / "retained.json"
        generate_fixtures(self.sources)
        self.checkpoint = capture(self.sources, self.witness)
        self.retained.write_text(json.dumps(asdict(self.checkpoint)), encoding="utf-8")

    def query(self, path, sql, parameters=()):
        with closing(sqlite3.connect(path)) as db, db:
            return db.execute(sql, parameters).fetchall()

    def cli(self, *arguments):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, arguments)],
            capture_output=True, text=True, check=False,
        )

    def report(self):
        return compare(self.sources, self.witness, self.checkpoint)

    def test_clean_baseline_has_no_findings(self):
        self.assertEqual(self.report(), {
            "ledgers": [{"ledger_id": ledger, "status": "complete"} for ledger in "ABC"],
            "findings": [],
        })

    def test_cli_controlled_mutations_and_repeatable_read_only_comparison(self):
        mutation = self.cli("mutate", self.sources)
        self.assertEqual(mutation.returncode, 0, mutation.stderr)
        paths = [self.witness, self.retained, *sorted(self.sources.iterdir())]
        before = [(path.read_bytes(), path.stat().st_mtime_ns) for path in paths]
        arguments = ("compare", self.sources, self.witness, self.retained)
        first = self.cli(*arguments)
        second = self.cli(*arguments)
        self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        expected = {
            "ledgers": [{"ledger_id": ledger, "status": "complete"} for ledger in "ABC"],
            "findings": [
                {
                    "ledger_id": ledger, "transaction_id": transaction_id, "kind": kind,
                    "row_count": count, "variant_count": variants,
                }
                for ledger, transaction_id, kind, count, variants in (
                    ("A", "TX-011", "modified", 1, 1),
                    ("A", "TX-022", "deleted", 0, 0),
                    ("B", "TX-033", "duplicate", 2, 1),
                    ("B", "TX-044", "conflict", 2, 2),
                    ("C", "TX-055", "modified", 1, 1),
                    ("C", "TX-101", "unexpected", 1, 1),
                )
            ],
        }
        self.assertEqual(json.loads(first.stdout), expected)
        self.assertEqual(paths[2:], sorted(self.sources.iterdir()))
        self.assertEqual(before, [(path.read_bytes(), path.stat().st_mtime_ns) for path in paths])
        self.assertNotEqual(self.cli("mutate", self.sources).returncode, 0)
        self.assertEqual(self.report(), expected)

    def test_formatting_change_is_a_modification(self):
        path = self.sources / "A.sqlite"
        raw, = self.query(path, "SELECT record_bytes FROM records WHERE row_id=1")[0]
        formatted = json.dumps(json.loads(raw), indent=2).encode("utf-8")
        self.assertEqual(json.loads(raw), json.loads(formatted))
        self.query(path, "UPDATE records SET record_bytes=? WHERE row_id=1", (formatted,))
        self.assertEqual(self.report()["findings"], [{
            "ledger_id": "A", "transaction_id": "TX-001", "kind": "modified",
            "row_count": 1, "variant_count": 1,
        }])

    def test_duplicate_and_conflict_coexist(self):
        path = self.sources / "B.sqlite"
        raw, = self.query(path, "SELECT record_bytes FROM records WHERE row_id=1")[0]
        for variant in (raw, raw + b" "):
            self.query(path, "INSERT INTO records (record_bytes) VALUES (?)", (variant,))
        self.assertEqual(self.report()["findings"], [
            {
                "ledger_id": "B", "transaction_id": "TX-001", "kind": kind,
                "row_count": 3, "variant_count": 2,
            }
            for kind in ("duplicate", "conflict")
        ])

    def test_conflict_without_original_is_also_modified(self):
        path = self.sources / "C.sqlite"
        raw, = self.query(path, "SELECT record_bytes FROM records WHERE row_id=1")[0]
        self.query(path, "UPDATE records SET record_bytes=? WHERE row_id=1", (raw + b" ",))
        self.query(path, "INSERT INTO records (record_bytes) VALUES (?)", (raw + b"\n",))
        self.assertEqual(self.report()["findings"], [
            {
                "ledger_id": "C", "transaction_id": "TX-001", "kind": kind,
                "row_count": 2, "variant_count": 2,
            }
            for kind in ("modified", "conflict")
        ])

    def test_incomplete_sources_suppress_only_their_deletion_findings(self):
        missing = self.sources / "A.sqlite"
        missing.unlink()
        self.query(self.sources / "B.sqlite", "UPDATE records SET record_bytes=? WHERE row_id=1",
                   (b"{malformed",))
        self.query(self.sources / "B.sqlite", "DELETE FROM records WHERE row_id=2")
        self.query(self.sources / "B.sqlite", """
            INSERT INTO records (record_bytes) SELECT record_bytes FROM records WHERE row_id=3
        """)
        self.query(self.sources / "C.sqlite", "DELETE FROM records WHERE row_id=4")
        report = self.report()
        self.assertEqual(
            [(item["ledger_id"], item["status"]) for item in report["ledgers"]],
            [("A", "incomplete"), ("B", "incomplete"), ("C", "complete")],
        )
        self.assertIn("snapshot read failed", report["ledgers"][0]["errors"][0])
        self.assertIn("row 1:", report["ledgers"][1]["errors"][0])
        self.assertEqual(
            [(item["ledger_id"], item["transaction_id"], item["kind"]) for item in report["findings"]],
            [("B", "TX-003", "duplicate"), ("C", "TX-004", "deleted")],
        )
        self.assertFalse(missing.exists())

    def test_compromised_witness_aborts_before_reading_sources(self):
        self.query(self.witness, "UPDATE observations SET record_bytes=? WHERE sequence=1", (b"changed",))
        with patch("independent_witness.read_source_snapshot") as read_source:
            with self.assertRaisesRegex(ValueError, "observation digest mismatch"):
                self.report()
        read_source.assert_not_called()
        result = self.cli("compare", self.sources, self.witness, self.retained)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("observation digest mismatch", result.stderr)

    def test_cli_rejects_missing_and_incorrect_checkpoint(self):
        arguments = ("compare", self.sources, self.witness, self.retained)
        self.retained.unlink()
        missing = self.cli(*arguments)
        self.assertEqual((missing.returncode, missing.stdout), (1, ""))
        self.retained.write_text(json.dumps({**asdict(self.checkpoint), "final_digest": "0" * 64}))
        incorrect = self.cli(*arguments)
        self.assertEqual((incorrect.returncode, incorrect.stdout), (1, ""))
        self.assertIn("final digest differs", incorrect.stderr)

    def test_comparison_uses_immutable_observations_even_after_witness_changes(self):
        def verify_then_edit(path, checkpoint):
            observations = verify(path, checkpoint)
            self.assertIsInstance(observations, tuple)
            self.assertEqual(len(observations), 300)
            with self.assertRaises(FrozenInstanceError):
                observations[0].record_bytes = b"changed"
            self.query(path, "UPDATE observations SET record_bytes=? WHERE sequence=1", (b"changed",))
            return observations

        with patch("independent_witness.verify", side_effect=verify_then_edit) as patched_verify:
            self.assertEqual(self.report()["findings"], [])
        patched_verify.assert_called_once_with(self.witness, self.checkpoint)
        with self.assertRaisesRegex(ValueError, "observation digest mismatch"):
            self.report()

    def test_fixture_mutation_rolls_back_all_ledgers_on_failure(self):
        self.query(self.sources / "C.sqlite", """
            CREATE TRIGGER reject_new_record BEFORE INSERT ON records
            BEGIN
                SELECT RAISE(ABORT, 'fixture write failure');
            END
        """)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "fixture write failure"):
            mutate_fixtures(self.sources)
        self.assertEqual(self.report()["findings"], [])


if __name__ == "__main__":
    unittest.main()
