from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, replace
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
from state_anchor import AnchorError, AnchoredAuthority, Closure, ClosureArchive, GENESIS
from temporal_reference import Receipt, TemporalAuthority, checkpoint_commitment


SCRIPT = Path(__file__).resolve().parents[1] / "state_anchor.py"


class StateAnchorTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.authority_path = self.root / "authority.sqlite"
        self.archive_path = self.root / "archive.sqlite"
        self.key = b"test" * 8
        self.checkpoint = Checkpoint(1, 300, "a" * 64)
        self.other = replace(self.checkpoint, final_digest="b" * 64)
        timestamp = datetime(2020, 1, 1, tzinfo=timezone.utc)
        self.authority = TemporalAuthority(
            self.authority_path, self.key, create=True, random_bytes=bytes, clock=lambda: timestamp,
        )
        self.archive = ClosureArchive.create(self.archive_path, self.authority.session_id)
        self.coordinator = AnchoredAuthority(self.authority, self.archive)
        self.genesis = self.archive.head()

    def edit(self, path, sql, parameters=()):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(sql, parameters)

    def first_closure(self):
        receipt = self.coordinator.submit(self.checkpoint, expected=self.genesis)
        closure = self.coordinator.advance(expected=self.genesis)
        return receipt, closure

    def forge(self, closed, checkpoint):
        receipt = Receipt(1, closed.session_id, closed.tick, closed.grid_fingerprint,
                          checkpoint_commitment(checkpoint), "")
        payload = json.dumps(receipt.payload(), sort_keys=True, ensure_ascii=True,
                             separators=(",", ":")).encode()
        tag = hmac.digest(self.key, b"IndependentWitness/temporal-reference/v1/receipt\0" + payload,
                          "sha256").hex()
        return replace(receipt, tag=tag)

    def test_finalization_preserves_complete_canonical_issuance_and_chain(self):
        receipt1 = self.coordinator.submit(self.checkpoint, expected=self.genesis)
        receipt2 = self.coordinator.submit(self.other, expected=self.genesis)
        self.assertTrue(self.authority.authenticate(receipt1, self.checkpoint))
        self.assertTrue(self.coordinator.verify_provisional(receipt1, self.checkpoint, expected=self.genesis))
        self.assertFalse(self.archive.verify_finalized(receipt1, self.checkpoint, self.genesis))
        closure = self.coordinator.advance(expected=self.genesis)
        reference = closure.reference()
        expected_receipts = tuple(sorted((receipt1, receipt2), key=lambda item: item.checkpoint_commitment))
        self.assertEqual(closure.receipts, expected_receipts)
        self.assertEqual(closure.timestamp, self.authority.state(1).timestamp)
        self.assertEqual(closure.previous_digest, GENESIS)
        expected = {
            "version": 1, "session_id": closure.session_id, "tick": 1,
            "grid_fingerprint": self.authority.state(1).grid_fingerprint,
            "timestamp": "2020-01-01T00:00:00.000000+00:00",
            "receipts": [asdict(receipt) for receipt in expected_receipts],
            "receipt_count": 2, "previous_digest": GENESIS,
        }
        encoded = json.dumps(expected, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
        self.assertEqual(closure.payload(), encoded)
        self.assertEqual(reference.digest, sha256(b"IndependentWitness/state-anchor/closure/v1\0" + encoded).hexdigest())
        self.assertEqual(Closure.read(encoded).reference(), reference)

        empty = self.coordinator.advance(expected=reference)
        self.assertEqual(empty.receipts, ())
        self.assertEqual(json.loads(empty.payload())["receipt_count"], 0)
        self.assertEqual(empty.previous_digest, reference.digest)
        reopened = ClosureArchive(self.archive_path)
        self.assertEqual(reopened.current_chain(empty.reference()), (closure, empty))
        self.assertTrue(reopened.verify_finalized(receipt1, self.checkpoint, reference))
        self.assertTrue(reopened.verify_finalized(receipt2, self.other, empty.reference()))
        self.assertFalse(reopened.verify_finalized(receipt1, self.other, empty.reference()))
        self.assertFalse(self.coordinator.verify_provisional(receipt1, self.checkpoint, expected=empty.reference()))

    def test_archive_rejects_invalid_and_conflicting_appends(self):
        active = self.authority.state()
        valid = Closure(active.session_id, 1, active.grid_fingerprint, active.timestamp, (), GENESIS)
        for candidate, error in (
            (replace(valid, tick=2), "next unfinalized tick"),
            (replace(valid, session_id="other"), "session differs"),
            (replace(valid, previous_digest="f" * 64), "predecessor differs"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(AnchorError, error):
                self.archive.append(candidate, expected=self.genesis)
        self.assertEqual(self.archive.head(), self.genesis)
        head = self.archive.append(valid, expected=self.genesis)
        with self.assertRaisesRegex(AnchorError, "next unfinalized tick"):
            self.archive.append(valid, expected=head)
        conflicting = replace(valid, timestamp="different timestamp")
        with self.assertRaisesRegex(AnchorError, "expected append head"):
            self.archive.append(conflicting, expected=self.genesis)
        self.assertEqual(self.archive.current_chain(head), (valid,))

    def test_finalized_tick_rejects_submission_and_stale_coordinator_head(self):
        _, closure = self.first_closure()
        with self.assertRaisesRegex(AnchorError, "unfinalized active state"):
            self.coordinator.submit(self.other, expected=closure.reference(), tick=1)
        for operation in (
            lambda: self.coordinator.submit(self.other, expected=self.genesis),
            lambda: self.coordinator.advance(expected=self.genesis),
        ):
            with self.assertRaisesRegex(AnchorError, "independently retained head"):
                operation()
        later = self.coordinator.submit(self.other, expected=closure.reference())
        self.assertEqual(later.tick, 2)

    def test_preclosure_authority_backup_cannot_reopen_finalized_tick(self):
        receipt = self.coordinator.submit(self.checkpoint, expected=self.genesis)
        backup = self.root / "before.sqlite"
        shutil.copyfile(self.authority_path, backup)
        reference = self.coordinator.advance(expected=self.genesis).reference()
        shutil.copyfile(backup, self.authority_path)
        self.assertEqual(self.authority.state().tick, 1)
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.submit(self.other, expected=reference, tick=1)
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.advance(expected=reference)
        self.assertTrue(self.archive.verify_finalized(receipt, self.checkpoint, reference))

    def test_removing_a_newer_authority_state_blocks_progression(self):
        _, closure = self.first_closure()
        self.edit(self.authority_path, "DELETE FROM states WHERE tick=2")
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.advance(expected=closure.reference())

    def test_reinstating_old_authenticated_active_row_is_detected(self):
        before = self.authority.state()
        with closing(sqlite3.connect(self.authority_path)) as db:
            old_tag, = db.execute("SELECT tag FROM states WHERE tick=1").fetchone()
        _, closure = self.first_closure()
        self.edit(self.authority_path, "DELETE FROM states WHERE tick=2")
        self.edit(self.authority_path, "UPDATE states SET status=?, tag=? WHERE tick=1",
                  (before.status, old_tag))
        self.assertEqual(self.authority.state(), before)
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.submit(self.other, expected=closure.reference())

    def test_forged_and_logged_historical_receipt_is_not_finalized(self):
        original, closure = self.first_closure()
        forged = self.forge(closure, self.other)
        reference = closure.reference()
        self.assertTrue(self.authority.authenticate(forged, self.other))
        self.assertFalse(self.archive.verify_finalized(forged, self.other, reference))
        self.edit(self.authority_path, "DELETE FROM receipts WHERE tick=1")
        self.edit(self.authority_path, "INSERT INTO receipts VALUES (?, ?, ?)",
                  (1, forged.checkpoint_commitment, forged.tag))
        self.assertEqual(self.authority.issued_receipt(1, self.other), forged)
        self.assertEqual(self.archive.current_chain(reference)[0].receipts, (original,))
        self.assertTrue(self.archive.verify_finalized(original, self.checkpoint, reference))
        self.assertFalse(self.archive.verify_finalized(forged, self.other, reference))
        with self.assertRaisesRegex(AnchorError, "authority history differs"):
            self.coordinator.submit(self.other, expected=reference)

    def test_finalized_verification_survives_loss_of_authority_and_key(self):
        receipt, closure = self.first_closure()
        self.authority_path.unlink()
        self.key = None
        self.authority = self.coordinator = None
        reopened = ClosureArchive(self.archive_path)
        self.assertTrue(reopened.verify_finalized(receipt, self.checkpoint, closure.reference()))
        self.assertFalse(reopened.verify_finalized(replace(receipt, tag="f" * 64),
                                                   self.checkpoint, closure.reference()))

    def test_interruption_after_archive_commit_fails_closed(self):
        receipt = self.coordinator.submit(self.checkpoint, expected=self.genesis)
        with patch.object(self.authority, "_advance", side_effect=OSError("interrupted after archive commit")):
            with self.assertRaisesRegex(OSError, "interrupted after archive commit"):
                self.coordinator.advance(expected=self.genesis)
        committed = self.archive.head()
        self.assertEqual((committed.tick, self.authority.state().tick), (1, 1))
        self.assertTrue(self.archive.verify_finalized(receipt, self.checkpoint, committed))
        restarted = AnchoredAuthority(TemporalAuthority(self.authority_path, self.key),
                                     ClosureArchive(self.archive_path))
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            restarted.submit(self.other, expected=committed)
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            restarted.advance(expected=committed)
        self.assertEqual(self.archive.head(), committed)

    def test_submission_is_serialized_with_closure(self):
        closure_written = Event()
        release = Event()
        advance_authority = self.authority._advance

        def delay(db, state):
            closure_written.set()
            if not release.wait(5):
                raise RuntimeError("test did not release authority")
            return advance_authority(db, state)

        with patch.object(self.authority, "_advance", side_effect=delay):
            with ThreadPoolExecutor(max_workers=2) as pool:
                advancing = pool.submit(self.coordinator.advance, expected=self.genesis)
                self.assertTrue(closure_written.wait(5))
                submission = pool.submit(self.coordinator.submit, self.other, expected=self.genesis)
                release.set()
                closed = advancing.result()
                with self.assertRaisesRegex(AnchorError, "independently retained head"):
                    submission.result()
        self.assertEqual(closed.receipts, ())
        self.assertIsNone(self.authority.issued_receipt(1, self.other))

    def test_archive_rollback_is_detected_with_fresh_reference_and_joint_rollback_can_fork(self):
        authority_backup = self.root / "authority-backup.sqlite"
        archive_backup = self.root / "archive-backup.sqlite"
        shutil.copyfile(self.authority_path, authority_backup)
        shutil.copyfile(self.archive_path, archive_backup)
        original, closure = self.first_closure()
        latest = closure.reference()
        shutil.copyfile(archive_backup, self.archive_path)
        with self.assertRaisesRegex(AnchorError, "archive prefix differs"):
            self.archive.verify_finalized(original, self.checkpoint, latest)
        with self.assertRaisesRegex(AnchorError, "independently retained head"):
            self.coordinator.submit(self.other, expected=latest)
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.submit(self.other, expected=self.genesis)

        shutil.copyfile(authority_backup, self.authority_path)
        altered = self.coordinator.submit(self.other, expected=self.genesis)
        fork = self.coordinator.advance(expected=self.genesis)
        self.assertTrue(self.archive.verify_finalized(altered, self.other, fork.reference()))
        with self.assertRaisesRegex(AnchorError, "archive prefix differs"):
            self.archive.verify_finalized(altered, self.other, latest)

    def test_archive_rewrite_is_rejected_by_original_reference(self):
        receipt, closure = self.first_closure()
        forged = self.forge(closure, self.other)
        rewritten = replace(closure, receipts=(forged,))
        self.edit(self.archive_path, "UPDATE closures SET payload=?, digest=? WHERE tick=1",
                  (rewritten.payload(), rewritten.reference().digest))
        with self.assertRaisesRegex(AnchorError, "archive prefix differs"):
            self.archive.verify_finalized(receipt, self.checkpoint, closure.reference())
        self.assertTrue(self.archive.verify_finalized(forged, self.other, rewritten.reference()))

    def test_false_evidence_accepted_before_closure_is_finalized(self):
        receipt = self.coordinator.submit(self.other, expected=self.genesis)
        self.assertTrue(self.coordinator.verify_provisional(receipt, self.other, expected=self.genesis))
        closure = self.coordinator.advance(expected=self.genesis)
        self.assertTrue(self.archive.verify_finalized(receipt, self.other, closure.reference()))

    def test_active_state_rollback_before_finalization_can_erase_receipts(self):
        backup = self.root / "active-before-issuance.sqlite"
        shutil.copyfile(self.authority_path, backup)
        original = self.coordinator.submit(self.checkpoint, expected=self.genesis)
        shutil.copyfile(backup, self.authority_path)
        self.assertTrue(self.authority.authenticate(original, self.checkpoint))
        self.assertFalse(self.coordinator.verify_provisional(original, self.checkpoint, expected=self.genesis))
        closure = self.coordinator.advance(expected=self.genesis)
        self.assertEqual(closure.receipts, ())
        self.assertFalse(self.archive.verify_finalized(original, self.checkpoint, closure.reference()))

    def test_cli_demonstrates_finalization_of_real_witness_checkpoint(self):
        sources = self.root / "sources"
        witness = self.root / "witness.sqlite"
        checkpoint_path = self.root / "checkpoint.json"
        secret = self.root / "demo.key"
        generate_fixtures(sources)
        checkpoint = capture(sources, witness)
        self.assertEqual(len(verify(witness, checkpoint)), 300)
        checkpoint_path.write_text(json.dumps(asdict(checkpoint)), encoding="utf-8")
        secret.touch(mode=0o600)
        secret.write_bytes(self.key)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), str(checkpoint_path), str(self.root / "demo-authority.sqlite"),
             str(self.root / "demo-archive.sqlite"), str(secret)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["provisional_before_closure"])
        self.assertTrue(report["finalized_after_closure"])
        self.assertEqual(report["closure"]["receipt_count"], 1)
        self.assertEqual(report["closure"]["receipts"][0]["checkpoint_commitment"],
                         checkpoint_commitment(checkpoint))


if __name__ == "__main__":
    unittest.main()
