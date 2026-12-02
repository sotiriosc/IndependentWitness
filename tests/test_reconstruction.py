from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import independent_witness as witness


SCRIPT = Path(__file__).resolve().parents[1] / "independent_witness.py"


class ReconstructionTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.sources = self.root / "sources"
        self.database = self.root / "witness.sqlite"
        self.retained = self.root / "checkpoint.json"
        self.output = self.root / "recovered"
        witness.generate_fixtures(self.sources)
        raw = (
            b'{ "source_timestamp": "2020-01-01T01:00:01.000+01:00", '
            b'"transaction_id": "TX-001", "amount_cents": 137 }\n'
        )
        self.query(self.sources / "B.sqlite",
                   "UPDATE records SET row_id=999, record_bytes=? WHERE row_id=1", (raw,))
        self.originals = {}
        for ledger in "ABC":
            records = self.records(self.sources / f"{ledger}.sqlite")
            self.originals[ledger] = sorted(records, key=lambda raw: json.loads(raw)["transaction_id"])
        self.checkpoint = witness.capture(self.sources, self.database)
        self.retained.write_text(json.dumps(asdict(self.checkpoint)), encoding="utf-8")

    def query(self, path, sql, parameters=()):
        with closing(sqlite3.connect(path)) as db, db:
            return db.execute(sql, parameters).fetchall()

    def records(self, path):
        return [row[0] for row in self.query(path, "SELECT record_bytes FROM records ORDER BY row_id")]

    def cli_reconstruct(self):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "reconstruct", str(self.database), str(self.retained),
             str(self.output)],
            capture_output=True, text=True, check=False,
        )

    def assert_no_stage(self):
        self.assertEqual(list(self.root.glob(".independent-witness-*")), [])

    def assert_no_output(self):
        self.assertFalse(self.output.exists())
        self.assert_no_stage()

    def test_cli_recovers_all_bytes_and_manifest_after_source_deletion(self):
        observations = witness.verify(self.database, self.checkpoint)
        paths = (self.database, self.retained)
        before = [(path.read_bytes(), path.stat().st_mtime_ns) for path in paths]
        for source in self.sources.iterdir():
            source.unlink()
        self.sources.rmdir()

        result = self.cli_reconstruct()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Reconstructed 300 records", result.stdout)
        self.assertEqual(
            sorted(path.name for path in self.output.iterdir()),
            ["A.sqlite", "B.sqlite", "C.sqlite", "manifest.json"],
        )
        manifest = json.loads((self.output / "manifest.json").read_bytes())
        self.assertEqual(manifest["checkpoint"], json.loads(self.retained.read_bytes()))
        self.assertEqual([ledger["ledger_id"] for ledger in manifest["ledgers"]], list("ABC"))
        for ledger in manifest["ledgers"]:
            ledger_id = ledger["ledger_id"]
            database = self.output / ledger["database"]
            self.assertEqual(database.name, f"{ledger_id}.sqlite")
            self.assertEqual(self.query(database, "PRAGMA table_info(records)"), [
                (0, "row_id", "INTEGER", 0, None, 1),
                (1, "record_bytes", "BLOB", 1, None, 0),
            ])
            recovered = self.records(database)
            self.assertEqual(len(recovered), 100)
            self.assertEqual(recovered, self.originals[ledger_id])
            expected_metadata = [
                {
                    "transaction_id": observation.transaction_id,
                    "witness_sequence": observation.sequence,
                    "source_timestamp": json.loads(observation.record_bytes)["source_timestamp"],
                    "capture_timestamp": observation.capture_timestamp,
                    "record_sha256": sha256(observation.record_bytes).hexdigest(),
                }
                for observation in observations
                if observation.ledger_id == ledger_id
            ]
            self.assertEqual(ledger["records"], expected_metadata)
            self.assertEqual(ledger["record_count"], len(recovered))
        self.assertEqual(manifest["ledgers"][1]["records"][0]["source_timestamp"],
                         "2020-01-01T01:00:01.000+01:00")
        self.assertEqual(witness.compare(self.output, self.database, self.checkpoint), {
            "findings": [],
            "ledgers": [{"ledger_id": ledger, "status": "complete"} for ledger in "ABC"],
        })
        self.assertFalse(self.sources.exists())
        self.assertEqual(before, [(path.read_bytes(), path.stat().st_mtime_ns) for path in paths])
        self.assert_no_stage()

    def test_reconstruction_never_reads_sources_or_generates_fixtures(self):
        def allow_verified_inputs_and_staged_ledgers(path):
            self.assertNotEqual(path.parent, self.sources)
            return read_only(path)

        read_only = witness.read_only
        with (
            patch.object(witness, "read_only", side_effect=allow_verified_inputs_and_staged_ledgers),
            patch.object(witness, "generate_fixtures", side_effect=AssertionError("fixture generated")),
            patch.object(witness, "fixture_records", side_effect=AssertionError("fixture regenerated")),
            patch.object(witness, "synthetic_record", side_effect=AssertionError("record regenerated")),
        ):
            witness.reconstruct(self.database, self.checkpoint, self.output)
        self.assertEqual(self.records(self.output / "B.sqlite"), self.originals["B"])

    def test_reconstruction_does_not_reopen_witness_after_verification(self):
        real_verify = witness.verify

        def verify_then_remove_witness(path, checkpoint):
            observations = real_verify(path, checkpoint)
            path.unlink()
            return observations

        with patch.object(witness, "verify", side_effect=verify_then_remove_witness) as verifier:
            witness.reconstruct(self.database, self.checkpoint, self.output)
        verifier.assert_called_once_with(self.database, self.checkpoint)
        self.assertFalse(self.database.exists())
        self.assertEqual(self.records(self.output / "A.sqlite"), self.originals["A"])

    def test_modified_witness_is_rejected_before_staging(self):
        self.query(self.database, "UPDATE observations SET record_bytes=? WHERE sequence=1", (b"x",))
        with patch.object(witness, "TemporaryDirectory") as stage:
            with self.assertRaisesRegex(ValueError, "observation digest mismatch"):
                witness.reconstruct(self.database, self.checkpoint, self.output)
        stage.assert_not_called()
        self.assert_no_output()

    def test_cli_rejects_missing_or_incorrect_checkpoint(self):
        self.retained.unlink()
        missing = self.cli_reconstruct()
        self.assertEqual((missing.returncode, missing.stdout), (1, ""))
        self.assertIn("checkpoint.json", missing.stderr)
        self.assert_no_output()
        self.retained.write_text(json.dumps(asdict(replace(self.checkpoint, final_digest="0" * 64))))
        incorrect = self.cli_reconstruct()
        self.assertEqual((incorrect.returncode, incorrect.stdout), (1, ""))
        self.assertIn("final digest differs", incorrect.stderr)
        self.assert_no_output()

    def test_fully_rehashed_witness_fails_against_authentic_checkpoint(self):
        previous = "0" * 64
        observations = witness.verify(self.database, self.checkpoint)
        with closing(sqlite3.connect(self.database)) as db, db:
            for observation in observations:
                raw = observation.record_bytes
                if observation.sequence == 1:
                    raw = raw.replace(b'"amount_cents":137', b'"amount_cents":999')
                    self.assertNotEqual(raw, observation.record_bytes)
                digest = replace(observation, record_bytes=raw, previous_digest=previous).digest()
                db.execute("""
                    UPDATE observations SET record_bytes=?, previous_digest=?, digest=?
                    WHERE sequence=?
                """, (raw, previous, digest, observation.sequence))
                previous = digest
        witness.verify(self.database, replace(self.checkpoint, final_digest=previous))
        with self.assertRaisesRegex(ValueError, "final digest differs"):
            witness.reconstruct(self.database, self.checkpoint, self.output)
        self.assert_no_output()

    def test_cli_rejects_existing_directory_file_and_dangling_link(self):
        self.output.mkdir()
        result = self.cli_reconstruct()
        self.assertEqual(result.returncode, 1)
        self.assertIn("already exists", result.stderr)
        self.assertEqual(list(self.output.iterdir()), [])
        self.output.rmdir()
        self.output.write_bytes(b"existing contents")
        self.assertEqual(self.cli_reconstruct().returncode, 1)
        self.assertEqual(self.output.read_bytes(), b"existing contents")
        self.output.unlink()
        target = self.root / "missing-target"
        self.output.symlink_to(target)
        self.assertEqual(self.cli_reconstruct().returncode, 1)
        self.assertEqual(self.output.readlink(), target)
        self.assert_no_stage()

    def test_destination_created_during_staging_is_preserved(self):
        publish = witness.publish_directory

        def create_destination_then_publish(staged, destination):
            destination.mkdir()
            original_inode = destination.stat().st_ino
            with self.assertRaises(FileExistsError):
                publish(staged, destination)
            self.assertEqual(destination.stat().st_ino, original_inode)
            raise FileExistsError("destination taken")

        with patch.object(witness, "publish_directory", side_effect=create_destination_then_publish):
            with self.assertRaises(FileExistsError):
                witness.reconstruct(self.database, self.checkpoint, self.output)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assert_no_stage()

    def test_staged_write_failure_leaves_no_published_or_staged_output(self):
        with patch.object(Path, "write_bytes", side_effect=OSError("simulated manifest failure")):
            with self.assertRaisesRegex(OSError, "simulated manifest failure"):
                witness.reconstruct(self.database, self.checkpoint, self.output)
        self.assert_no_output()
        witness.reconstruct(self.database, self.checkpoint, self.output)
        self.assertTrue((self.output / "manifest.json").is_file())
        self.assert_no_stage()

    def test_staged_record_validation_failure_prevents_publication(self):
        write_ledger = witness.write_ledger

        def write_then_corrupt(path, records):
            write_ledger(path, records)
            if path.name == "C.sqlite":
                self.query(path, "DELETE FROM records WHERE row_id=100")

        with patch.object(witness, "write_ledger", side_effect=write_then_corrupt):
            with self.assertRaisesRegex(ValueError, "does not match the verified observations"):
                witness.reconstruct(self.database, self.checkpoint, self.output)
        self.assert_no_output()


if __name__ == "__main__":
    unittest.main()
