from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from independent_witness import Checkpoint, capture, generate_fixtures, verify
from temporal_reference import Receipt, TemporalAuthority, checkpoint_commitment


SCRIPT = Path(__file__).resolve().parents[1] / "temporal_reference.py"


class TemporalReferenceTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "authority.sqlite"
        self.key = b"synthetic test key material only"
        self.checkpoint = Checkpoint(1, 300, "a" * 64)
        self.other = replace(self.checkpoint, final_digest="b" * 64)
        self.clock = lambda: datetime(2020, 1, 1, tzinfo=timezone.utc)
        grids = iter((bytes(range(192)), b"\x80" * 192, b"\x81" * 192))

        def next_grid(size):
            self.assertEqual(size, 192)
            return next(grids)

        self.authority = TemporalAuthority(
            self.path, self.key, create=True, random_bytes=next_grid, clock=self.clock,
        )

    def edit_state(self, sql, parameters):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(sql, parameters)

    def test_default_randomness_requests_192_bytes(self):
        with patch("secrets.token_bytes", return_value=b"\xc0" * 192) as random_bytes:
            authority = TemporalAuthority(
                self.root / "default.sqlite", self.key, create=True,
            )
            self.assertEqual(authority.state().grid, b"\xc0" * 192)
            self.assertEqual(random_bytes.call_args_list[-1].args, (192,))

    def test_grid_persists_and_advances_with_a_frozen_clock(self):
        first = self.authority.state()
        self.assertEqual((first.tick, first.status), (1, "active"))
        self.assertEqual(first.grid, bytes(range(192)))
        self.assertEqual(first.grid_fingerprint, sha256(first.grid).hexdigest())
        self.assertIsNone(self.authority.state(2))
        second = self.authority.advance()
        self.assertEqual((second.tick, second.status), (2, "active"))
        self.assertEqual(first.timestamp, second.timestamp)
        self.assertEqual(second.grid, b"\x80" * 192)
        self.assertNotEqual(first.grid_fingerprint, second.grid_fingerprint)
        self.assertIsNone(self.authority.state(3))
        restarted = TemporalAuthority(self.path, self.key)
        self.assertEqual(restarted.state(), second)
        self.assertEqual(restarted.state(1), replace(first, status="closed"))

    def test_restart_preserves_receipt_and_duplicate_rejection(self):
        receipt = self.authority.submit(self.checkpoint)
        restarted = TemporalAuthority(self.path, self.key)
        self.assertEqual(restarted.issued_receipt(1, self.checkpoint), receipt)
        with self.assertRaisesRegex(ValueError, "already submitted"):
            restarted.submit(self.checkpoint)
        self.authority.advance()
        self.assertEqual(restarted.state(1).status, "closed")
        self.assertTrue(restarted.authenticate(receipt, self.checkpoint))
        self.assertEqual(restarted.issued_receipt(1, self.checkpoint), receipt)
        later = restarted.submit(self.checkpoint)
        self.assertEqual(later.tick, 2)
        self.assertTrue(restarted.authenticate(later, self.checkpoint))
        self.assertIsNone(restarted.issued_receipt(3, self.checkpoint))

    def test_closed_and_future_ticks_cannot_be_requested(self):
        self.authority.advance()
        for tick in (1, 3, True):
            with self.subTest(tick=tick), self.assertRaisesRegex(ValueError, "not the active"):
                self.authority.submit(self.checkpoint, tick=tick)
        self.assertIsNone(self.authority.issued_receipt(1, self.checkpoint))
        self.assertEqual(self.authority.submit(self.checkpoint, tick=2).tick, 2)

    def test_failed_advance_rolls_back_closure(self):
        def bad_randomness(_):
            return b"short"

        restarted = TemporalAuthority(self.path, self.key, random_bytes=bad_randomness)
        with self.assertRaisesRegex(ValueError, "exactly 192 bytes"):
            restarted.advance()
        self.assertEqual(restarted.state().tick, 1)
        self.assertEqual(restarted.state(1).status, "active")
        self.assertIsNone(restarted.state(2))
        self.assertEqual(restarted.submit(self.checkpoint).tick, 1)

    def test_submission_cannot_bind_to_state_being_closed(self):
        advancing = Event()
        release = Event()
        submitting = Event()

        def pause_in_advance(size):
            advancing.set()
            if not release.wait(5):
                raise RuntimeError("advance was not released")
            return b"\x01" * size

        def submit():
            submitting.set()
            return self.authority.submit(self.checkpoint, tick=1)

        restarted = TemporalAuthority(self.path, self.key, random_bytes=pause_in_advance)
        with ThreadPoolExecutor(max_workers=2) as pool:
            advancement = pool.submit(restarted.advance)
            self.assertTrue(advancing.wait(5))
            submission = pool.submit(submit)
            try:
                self.assertTrue(submitting.wait(5))
            finally:
                release.set()
            self.assertEqual(advancement.result().tick, 2)
            with self.assertRaisesRegex(ValueError, "not the active"):
                submission.result()
        self.assertIsNone(self.authority.issued_receipt(1, self.checkpoint))

    def test_receipt_changes_fail_authentication(self):
        receipt = self.authority.submit(self.checkpoint)
        self.authority.advance()
        for change in (
            {"protocol_version": 2}, {"protocol_version": True}, {"tick": 2},
            {"grid_fingerprint": self.authority.state(2).grid_fingerprint},
            {"checkpoint_commitment": checkpoint_commitment(self.other)},
            {"session_id": "different-session"}, {"tag": "é" * 64},
        ):
            with self.subTest(change=change):
                self.assertFalse(self.authority.authenticate(replace(receipt, **change), self.checkpoint))
        self.assertFalse(self.authority.authenticate(receipt, self.other))
        self.assertTrue(self.authority.authenticate(receipt, self.checkpoint))

    def test_wrong_key_and_cross_session_receipt_are_rejected(self):
        receipt = self.authority.submit(self.checkpoint)
        with self.assertRaisesRegex(ValueError, "session or key"):
            TemporalAuthority(self.path, b"x" * 32)
        alternate = TemporalAuthority(self.root / "other.sqlite", self.key, create=True)
        self.assertFalse(alternate.authenticate(receipt, self.checkpoint))
        raw_database = self.path.read_bytes()
        self.assertNotIn(self.key, raw_database)
        self.assertNotIn(self.key.hex().encode("ascii"), raw_database)

    def test_old_grid_and_later_receipt_cannot_be_reused(self):
        old_receipt = self.authority.submit(self.checkpoint)
        new = self.authority.advance()
        newer_receipt = self.authority.submit(self.other)
        copied_grid_hash = sha256(self.authority.state(1).grid).hexdigest()
        self.assertEqual(copied_grid_hash, old_receipt.grid_fingerprint)
        transplanted = replace(newer_receipt, tick=1, grid_fingerprint=copied_grid_hash)
        self.assertFalse(self.authority.authenticate(transplanted, self.other))
        self.assertEqual(newer_receipt.tick, new.tick)
        self.assertTrue(self.authority.authenticate(newer_receipt, self.other))

    def test_corrupted_grid_or_state_metadata_is_detected(self):
        receipt = self.authority.submit(self.checkpoint)
        first = self.authority.state()
        replacement = b"x" * 192
        self.edit_state("UPDATE states SET grid=?, grid_fingerprint=? WHERE tick=1",
                        (replacement, sha256(replacement).hexdigest()))
        with self.assertRaisesRegex(ValueError, "state failed authentication"):
            self.authority.authenticate(receipt, self.checkpoint)
        self.edit_state("UPDATE states SET grid=?, grid_fingerprint=?, timestamp=? WHERE tick=1",
                        (first.grid, first.grid_fingerprint, "fake time"))
        with self.assertRaisesRegex(ValueError, "state failed authentication"):
            self.authority.authenticate(receipt, self.checkpoint)
        self.edit_state("UPDATE states SET timestamp=?, status='closed' WHERE tick=1",
                        (first.timestamp,))
        with self.assertRaisesRegex(ValueError, "state failed authentication"):
            self.authority.authenticate(receipt, self.checkpoint)

    def test_database_rollback_can_reopen_a_previously_closed_tick(self):
        original = self.authority.submit(self.checkpoint)
        backup = self.root / "backup.sqlite"
        shutil.copyfile(self.path, backup)
        self.authority.advance()
        later = self.authority.submit(self.other)
        with self.assertRaisesRegex(ValueError, "not the active"):
            self.authority.submit(self.other, tick=1)
        shutil.copyfile(backup, self.path)
        restored = TemporalAuthority(self.path, self.key)
        self.assertEqual(restored.state(1).status, "active")
        self.assertTrue(restored.authenticate(original, self.checkpoint))
        self.assertFalse(restored.authenticate(later, self.other))
        backdated = restored.submit(self.other)
        self.assertEqual(backdated.tick, 1)
        self.assertTrue(restored.authenticate(backdated, self.other))

    def test_key_holder_can_authenticate_an_unissued_historical_receipt(self):
        historical = self.authority.state()
        self.authority.advance()
        forged = Receipt(1, historical.session_id, historical.tick,
                         historical.grid_fingerprint, checkpoint_commitment(self.other), "")
        envelope = json.dumps(forged.payload(), sort_keys=True, ensure_ascii=True,
                              separators=(",", ":")).encode("utf-8")
        tag = hmac.digest(self.key, b"IndependentWitness/temporal-reference/v1/receipt\0" + envelope,
                          "sha256").hex()
        forged = replace(forged, tag=tag)
        self.assertTrue(self.authority.authenticate(forged, self.other))
        self.assertIsNone(self.authority.issued_receipt(historical.tick, self.other))

    def test_cli_controls_with_real_witness_checkpoint(self):
        sources = self.root / "sources"
        witness_path = self.root / "witness.sqlite"
        retained = self.root / "checkpoint.json"
        key_file = self.root / "external.key"
        authority_path = self.root / "demo.sqlite"
        generate_fixtures(sources)
        checkpoint = capture(sources, witness_path)
        self.assertEqual(len(verify(witness_path, checkpoint)), 300)
        retained.write_text(json.dumps(vars(checkpoint)), encoding="utf-8")
        key_file.touch(mode=0o600)
        key_file.write_bytes(self.key)
        inputs_before = (retained.read_bytes(), witness_path.read_bytes())
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(retained), str(authority_path), str(key_file)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["A_self_reported_timestamp"]["alternate_claim_accepted"])
        self.assertTrue(report["B_grid_lookup_without_binding"]["copied_grid_claim_accepted"])
        self.assertEqual(report["C_authenticated_binding"], {
            "original_historical_receipt_valid": True, "original_receipt_valid_for_alternate": False,
            "closed_state_submission_rejected": True, "alternate_receipt_tick": 2,
        })
        grid = report["grid_state"]
        self.assertEqual([len(row) for row in grid["grid"]], [8] * 8)
        raw = bytes.fromhex("".join(color for row in grid["grid"] for color in row))
        self.assertEqual(len(raw), 192)
        self.assertEqual(sha256(raw).hexdigest(), grid["grid_fingerprint"])
        restarted = TemporalAuthority(authority_path, self.key)
        self.assertTrue(restarted.authenticate(Receipt(**report["receipt"]), checkpoint))
        self.assertEqual(inputs_before, (retained.read_bytes(), witness_path.read_bytes()))


if __name__ == "__main__":
    unittest.main()
