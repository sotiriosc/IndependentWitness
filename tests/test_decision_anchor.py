from contextlib import closing
from dataclasses import asdict, replace
from hashlib import sha256
import hmac
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from decision_anchor import (
    DecisionCommitment, TypedAuthority, TypedClosure, TypedClosureArchive, commit_history,
    verify_anchored,
)
from decision_history import DecisionHistory, DecisionReference, HistoricalPolicy
from independent_witness import canonical_json, capture, generate_fixtures
from input_validation import Source
from state_anchor import AnchorError, Closure, ClosureArchive
from state_validation import Account, InitialState, synthetic_bundle
from temporal_reference import TemporalAuthority, tagged_bytes


SCRIPT = Path(__file__).resolve().parents[1] / "decision_anchor.py"


class DecisionAnchorTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        sources = {name: Source(role, sha256(f"public-typed-test:{name}".encode()).digest(), name)
                   for name, role in (("alice-debit", "sender"), ("alice-credit", "receiver"),
                                      ("bob-debit", "sender"), ("bob-credit", "receiver"),
                                      ("settler", "settlement"))}
        self.policy = HistoricalPolicy(InitialState((
            Account("Alice", "USD", 1000, "alice-debit", "alice-credit"),
            Account("Bob", "USD", 100, "bob-debit", "bob-credit"),
        ), ("settler",)), sources)
        self.history_id = "history-origin"
        self.history = DecisionHistory.create(self.root / "history.sqlite", self.policy,
                                              history_id=self.history_id)
        self.key = b"test-authority-key".ljust(32, b"!")
        self.authority_path = self.root / "authority.sqlite"
        self.archive_path = self.root / "archive.sqlite"
        self.coordinator = TypedAuthority(self.authority_path, self.archive_path, self.key, create=True)
        self.archive = self.coordinator.archive
        self.genesis = self.archive.head()

    def bundle(self, event, amount=250, before=(1000, 100)):
        return synthetic_bundle(event, "Alice", "Bob", amount, before,
                                ("alice-debit", "bob-credit", "settler"), self.policy.registry)

    def record(self, event, inputs=None):
        return self.history.submit(event, self.bundle(event) if inputs is None else inputs, self.policy)

    def finalize(self, head, evidence=None):
        evidence = commit_history(self.history, head) if evidence is None else evidence
        receipt = self.coordinator.submit(evidence, expected=self.genesis)
        reference = self.coordinator.advance(expected=self.genesis).reference()
        return receipt, reference

    def verify(self, receipt, reference, *, history=None, policy=None, expected_id=None):
        return verify_anchored(history or self.history, policy or self.policy, receipt, self.archive,
                               reference=reference, expected_history_id=expected_id or self.history_id)

    def edit_row(self, sequence, mutate, *, rehash=False):
        with closing(sqlite3.connect(self.history.path)) as db, db:
            rows = db.execute("SELECT sequence, payload FROM decisions WHERE sequence>=? ORDER BY sequence",
                              (sequence,)).fetchall()
            previous = None
            for index, raw in rows:
                record = json.loads(raw)
                if index == sequence:
                    mutate(record)
                if not rehash:
                    db.execute("UPDATE decisions SET payload=? WHERE sequence=?",
                               (canonical_json(record), index))
                    return
                if previous is not None:
                    record["previous_decision_digest"] = previous
                encoded = canonical_json(record)
                previous = sha256(b"IndependentWitness/decision-history/v1/decision\0" + encoded).hexdigest()
                db.execute("UPDATE decisions SET payload=?, digest=? WHERE sequence=?",
                           (encoded, previous, index))
            return DecisionReference(index, previous)

    def test_finalized_prefix_replays_exactly_and_keeps_rejected_originals(self):
        originals = self.bundle("first")
        self.record("first", originals)
        rejected = self.record("bad", (b"\xff\0", b"invalid", b"invalid"))
        evidence = commit_history(self.history, rejected.reference)
        independently_hashed = sha256(
            b"IndependentWitness/typed-anchor/v1/evidence\0" + canonical_json(asdict(evidence))
        ).hexdigest()
        self.assertEqual(evidence.digest, independently_hashed)
        receipt = self.coordinator.submit(evidence, expected=self.genesis)
        self.assertTrue(self.coordinator.verify_provisional(receipt, expected=self.genesis))
        self.assertFalse(self.archive.verify_finalized(receipt, self.genesis))
        self.assertEqual(self.verify(receipt, self.genesis).historical_finalization, "rejected")
        closed = self.coordinator.advance(expected=self.genesis)
        reference = closed.reference()
        self.assertEqual(TypedClosure.read(closed.payload()), closed)
        self.assertFalse(self.coordinator.verify_provisional(receipt, expected=reference))
        self.record("later", self.bundle("later", 100, (750, 350)))
        result = self.verify(receipt, reference)
        self.assertEqual((result.cryptographic_integrity, result.historical_finalization,
                          result.semantic_replay, result.external_event_truth),
                         ("verified", "verified", "verified", "unestablished"))
        self.assertEqual(result.reconstruction.reference, rejected.reference)
        self.assertEqual(dict(result.reconstruction.state.balances), {"Alice": 750, "Bob": 350})
        rows = [entry.read() for entry in result.reconstruction.decisions]
        self.assertEqual([row["decision"]["status"] for row in rows], ["accepted", "rejected"])
        self.assertEqual(rows[0]["original_inputs_hex"], [raw.hex() for raw in originals])
        self.assertEqual(rows[1]["original_inputs_hex"], ["ff00", "696e76616c6964", "696e76616c6964"])

    def test_history_identity_separates_identical_claims_and_policy(self):
        originals = self.bundle("first")
        first = self.record("first", originals)
        copy = DecisionHistory.create(self.root / "copy.sqlite", self.policy, history_id="another-history")
        another = copy.submit("first", originals, self.policy)
        self.assertNotEqual(first.reference.digest, another.reference.digest)
        receipt, reference = self.finalize(first.reference)
        wrong_identity = self.verify(receipt, reference, expected_id="another-history")
        self.assertEqual(wrong_identity.cryptographic_integrity, "rejected")
        self.assertIn("different history", wrong_identity.reason)
        self.assertEqual(self.verify(receipt, reference, history=copy).cryptographic_integrity, "rejected")

    def test_identity_metadata_edit_breaks_anchored_chain(self):
        receipt, reference = self.finalize(self.record("first").reference)
        with closing(sqlite3.connect(self.history.path)) as db, db:
            db.execute("UPDATE history_identity SET identity='substituted-id'")
        result = self.verify(receipt, reference)
        self.assertEqual(result.cryptographic_integrity, "rejected")
        self.assertEqual(result.historical_finalization, "verified")

    def test_legacy_evidence_and_typed_storage_cannot_be_used_interchangeably(self):
        sources = self.root / "witness-sources"
        generate_fixtures(sources)
        checkpoint = capture(sources, self.root / "witness.sqlite")
        legacy = TemporalAuthority(self.root / "legacy-authority.sqlite", self.key, create=True)
        receipt_v1 = legacy.submit(checkpoint)
        with self.assertRaisesRegex(AnchorError, "typed decision commitment required"):
            self.coordinator.submit(checkpoint, expected=self.genesis)
        self.assertEqual(self.verify(receipt_v1, self.genesis).historical_finalization, "rejected")
        with self.assertRaisesRegex(ValueError, "authority storage format"):
            TemporalAuthority(self.authority_path, self.key)
        with self.assertRaisesRegex(AnchorError, "archive storage format"):
            ClosureArchive(self.archive_path).head()
        legacy_archive = ClosureArchive.create(self.root / "legacy-archive.sqlite", legacy.session_id)
        with self.assertRaisesRegex(AnchorError, "archive storage format"):
            TypedClosureArchive(legacy_archive.path).head()
        state = legacy.state()
        legacy_closure = Closure(state.session_id, state.tick, state.grid_fingerprint, state.timestamp,
                                 (receipt_v1,), legacy_archive.head().digest)
        with self.assertRaisesRegex(AnchorError, "closure format"):
            self.archive.append(legacy_closure, expected=self.genesis)
        self.assertEqual(legacy_archive.append(legacy_closure, expected=legacy_archive.head()).tick, 1)

    def test_typed_evidence_discriminator_is_validated_including_archive_decode(self):
        legacy = DecisionHistory.create(self.root / "legacy-history.sqlite", self.policy)
        head = legacy.verify_structure(None).reference
        with self.assertRaisesRegex(AnchorError, "requires identified"):
            commit_history(legacy, head)
        new = self.record("first")
        evidence = commit_history(self.history, new.reference)
        for changes in ({"evidence_type": "witness-checkpoint"}, {"version": True},
                        {"history_format_version": 1}):
            with self.subTest(changes=changes), self.assertRaisesRegex(AnchorError, "invalid typed"):
                DecisionCommitment(**{**asdict(evidence), **changes})
        self.coordinator.submit(evidence, expected=self.genesis)
        closure = self.coordinator.advance(expected=self.genesis)
        value = json.loads(closure.payload())
        value["receipts"][0]["evidence"]["evidence_type"] = "witness-checkpoint"
        with self.assertRaisesRegex(AnchorError, "invalid archived closure"):
            TypedClosure.read(canonical_json(value))

    def test_supplied_policy_or_keys_substitution_blocks_semantic_replay(self):
        receipt, reference = self.finalize(self.record("first").reference)
        sources = dict(self.policy.sources)
        sources["settler"] = replace(sources["settler"], provenance_domain="substituted")
        changed_policy = HistoricalPolicy(self.policy.initial, sources)
        sources["settler"] = replace(self.policy.sources["settler"], key=b"x" * 32)
        changed_keys = HistoricalPolicy(self.policy.initial, sources)
        for incorrect, reason in ((changed_policy, "supplied policy"), (changed_keys, "historical keys")):
            with self.subTest(reason=reason):
                result = self.verify(receipt, reference, policy=incorrect)
                self.assertEqual((result.historical_finalization, result.cryptographic_integrity,
                                  result.semantic_replay), ("verified", "verified", "rejected"))
                self.assertIn(reason, result.reason)

    def test_finalized_wrong_policy_commitment_cannot_verify_history(self):
        head = self.record("first").reference
        claimed = replace(commit_history(self.history, head), policy_commitment="0" * 64)
        receipt, reference = self.finalize(head, claimed)
        result = self.verify(receipt, reference)
        self.assertEqual((result.historical_finalization, result.cryptographic_integrity),
                         ("verified", "rejected"))
        self.assertIn("policy commitment differs", result.reason)

    def test_changes_to_input_bytes_or_findings_fail_against_anchored_head(self):
        last = self.record("bad", (b"broken",))
        receipt, reference = self.finalize(last.reference)
        backup = self.root / "intact.sqlite"
        shutil.copyfile(self.history.path, backup)
        edits = (
            lambda record: record["original_inputs_hex"].__setitem__(0, "00"),
            lambda record: record["validation"]["inputs"][0].__setitem__("structural", "valid"),
        )
        for edit in edits:
            shutil.copyfile(backup, self.history.path)
            self.edit_row(1, edit)
            result = self.verify(receipt, reference)
            self.assertEqual((result.historical_finalization, result.cryptographic_integrity,
                              result.semantic_replay), ("verified", "rejected", "not_checked"))

    def test_fully_rehashed_alternate_history_fails_authentic_finalization(self):
        self.record("bad", (b"original malformed",))
        last = self.record("first")
        receipt, reference = self.finalize(last.reference)
        alternate = self.edit_row(1, lambda record: record["original_inputs_hex"].__setitem__(
            0, b"alternate malformed".hex()), rehash=True)
        self.assertNotEqual(alternate, last.reference)
        self.assertEqual(self.history.replay(self.policy, expected=alternate).reference, alternate)
        result = self.verify(receipt, reference)
        self.assertEqual(result.cryptographic_integrity, "rejected")
        self.assertIn("independently retained reference", result.reason)

    def test_rolled_back_history_cannot_satisfy_newer_finalized_prefix(self):
        first = self.record("first")
        backup = self.root / "earlier.sqlite"
        shutil.copyfile(self.history.path, backup)
        latest = self.record("second", self.bundle("second", 100, (750, 350)))
        receipt, reference = self.finalize(latest.reference)
        shutil.copyfile(backup, self.history.path)
        self.assertEqual(self.history.replay(self.policy, expected=first.reference).reference, first.reference)
        result = self.verify(receipt, reference)
        self.assertEqual((result.historical_finalization, result.cryptographic_integrity),
                         ("verified", "rejected"))

    def forged_receipt_case(self):
        first = self.record("first")
        real, reference = self.finalize(first.reference)
        latest = self.record("second", self.bundle("second", 100, (750, 350)))
        forged = replace(real, evidence=commit_history(self.history, latest.reference))
        tag = hmac.digest(self.key, tagged_bytes(b"typed-evidence-receipt/v1", forged.payload()),
                          "sha256").hex()
        return replace(forged, tag=tag), reference

    def assert_forgery_rejected(self, receipt, reference):
        result = self.verify(receipt, reference)
        self.assertEqual(result.historical_finalization, "rejected")
        self.assertIsNone(result.reconstruction)

    def test_key_forged_historical_receipt_is_absent_from_archive(self):
        self.assert_forgery_rejected(*self.forged_receipt_case())

    def test_negative_control_skipping_membership_trips_forgery_assertion(self):
        receipt, reference = self.forged_receipt_case()
        with patch.object(self.archive, "verify_finalized", return_value=True):
            with self.assertRaisesRegex(AssertionError, "verified"):
                self.assert_forgery_rejected(receipt, reference)

    def incorrect_semantics_case(self):
        self.record("bad", (b"malformed evidence",))
        forged = self.edit_row(1, lambda record: record["validation"]["inputs"][0].__setitem__(
            "structural", "valid"), rehash=True)
        return self.finalize(forged)

    def assert_semantic_mismatch_rejected(self, receipt, reference):
        result = self.verify(receipt, reference)
        self.assertEqual((result.historical_finalization, result.cryptographic_integrity),
                         ("verified", "verified"))
        self.assertEqual(result.semantic_replay, "rejected")
        self.assertIn("semantic replay disagrees", result.reason)

    def test_finalized_structural_commitment_to_wrong_findings_fails_semantic_replay(self):
        self.assert_semantic_mismatch_rejected(*self.incorrect_semantics_case())

    def test_negative_control_skipping_semantic_replay_trips_assertion(self):
        receipt, reference = self.incorrect_semantics_case()
        with patch("decision_anchor.replay_snapshot", side_effect=lambda snapshot, _: snapshot.audit):
            with self.assertRaisesRegex(AssertionError, "verified"):
                self.assert_semantic_mismatch_rejected(receipt, reference)

    def test_replays_same_immutable_snapshot_after_history_file_is_removed(self):
        last = self.record("first")
        receipt, reference = self.finalize(last.reference)
        read = self.history.read_snapshot

        def capture_then_delete(*args, **kwargs):
            snapshot = read(*args, **kwargs)
            self.history.path.unlink()
            return snapshot

        with patch.object(self.history, "read_snapshot", side_effect=capture_then_delete) as captured:
            result = self.verify(receipt, reference)
        captured.assert_called_once_with(last.reference, prefix=True)
        self.assertEqual(result.semantic_replay, "verified")
        self.assertEqual(dict(result.reconstruction.state.balances), {"Alice": 750, "Bob": 350})

    def test_typed_coordinator_requires_current_archive_head_and_detects_rollback(self):
        last = self.record("first")
        evidence = commit_history(self.history, last.reference)
        backup = self.root / "authority-backup.sqlite"
        shutil.copyfile(self.authority_path, backup)
        receipt = self.coordinator.submit(evidence, expected=self.genesis)
        with self.assertRaisesRegex(AnchorError, "already submitted"):
            self.coordinator.submit(evidence, expected=self.genesis)
        newest = self.coordinator.advance(expected=self.genesis).reference()
        with self.assertRaisesRegex(AnchorError, "independently retained head"):
            self.coordinator.advance(expected=self.genesis)
        with self.assertRaisesRegex(AnchorError, "unfinalized active state"):
            self.coordinator.submit(evidence, expected=newest, tick=1)
        shutil.copyfile(backup, self.authority_path)
        reopened = TypedAuthority(self.authority_path, self.archive_path, self.key)
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            reopened.submit(evidence, expected=newest)
        self.assertEqual(self.verify(receipt, newest).semantic_replay, "verified")

    def test_interrupted_progression_cannot_reopen_finalized_tick(self):
        evidence = commit_history(self.history, self.record("first").reference)
        receipt = self.coordinator.submit(evidence, expected=self.genesis)
        with patch.object(self.coordinator.authority, "_advance", side_effect=OSError("interrupted")):
            with self.assertRaisesRegex(OSError, "interrupted"):
                self.coordinator.advance(expected=self.genesis)
        # Model the custodian inspecting and independently confirming the committed archive.
        reference = TypedClosureArchive(self.archive_path).head()
        self.assertEqual(self.verify(receipt, reference).semantic_replay, "verified")
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.advance(expected=reference)

    def test_cli_reconstructs_without_operational_databases_and_false_event_survives(self):
        run = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True,
                             timeout=8, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(run.stdout)
        self.assertTrue(report["provisional_before_closure"])
        self.assertFalse(report["finalized_before_closure"])
        self.assertTrue(report["source_operational_and_authority_databases_removed"])
        self.assertEqual(report["replayed_decisions"], ["accepted", "rejected", "accepted"])
        self.assertEqual(report["malformed_originals_hex"], ["ff", "ff"])
        self.assertEqual(report["balances"], {"Alice": 700, "Bob": 400})
        self.assertEqual(report["external_event_truth"], "unestablished")
        self.assertFalse(report["last_event_in_external_fixture"])


if __name__ == "__main__":
    unittest.main()
