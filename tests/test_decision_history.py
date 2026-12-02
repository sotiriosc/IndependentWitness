from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

from decision_history import DecisionHistory, DecisionReference, HistoricalPolicy, ReplayError
from independent_witness import canonical_json
from input_validation import Source, encode_claim, parse_claim
from state_validation import (
    Account, InitialState, StateIntegrityError, StateReference, StateStore, synthetic_bundle,
    transition_payload,
)


SCRIPT = Path(__file__).resolve().parents[1] / "decision_history.py"


def decision_digest(raw):
    return sha256(b"IndependentWitness/decision-history/v1/decision\0" + raw).hexdigest()


class DecisionHistoryTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "preserved.sqlite"
        self.sources = {
            name: Source(role, sha256(f"synthetic-replay-key:{name}".encode()).digest(), name)
            for name, role in (("alice-debit", "sender"), ("alice-credit", "receiver"),
                               ("bob-debit", "sender"), ("bob-credit", "receiver"),
                               ("settler", "settlement"), ("unused-settler", "settlement"))
        }
        self.initial = InitialState((
            Account("Alice", "USD", 1000, "alice-debit", "alice-credit"),
            Account("Bob", "USD", 100, "bob-debit", "bob-credit"),
        ), ("settler",))
        self.policy = HistoricalPolicy(self.initial, self.sources)
        self.store = DecisionHistory.create(self.path, self.policy)
        self.genesis = self.store.verify_structure(None).reference

    def bundle(self, event, amount=250, before=(1000, 100)):
        return synthetic_bundle(event, "Alice", "Bob", amount, before,
                                ("alice-debit", "bob-credit", "settler"), self.policy.registry)

    def submit(self, event, inputs=None):
        return self.store.submit(event, self.bundle(event) if inputs is None else inputs, self.policy)

    def edit(self, sql, parameters=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(sql, parameters)

    def rewrite(self, mutate, *, rehash=False):
        with closing(sqlite3.connect(self.path)) as db, db:
            rows = db.execute("SELECT sequence, payload FROM decisions ORDER BY sequence").fetchall()
            previous = self.genesis.digest
            for sequence, raw in rows:
                record = json.loads(raw)
                mutate(sequence, record)
                if rehash:
                    record["previous_decision_digest"] = previous
                encoded = canonical_json(record)
                if rehash:
                    previous = decision_digest(encoded)
                    db.execute("UPDATE decisions SET payload=?, digest=? WHERE sequence=?",
                               (encoded, previous, sequence))
                else:
                    db.execute("UPDATE decisions SET payload=? WHERE sequence=?", (encoded, sequence))
        return DecisionReference(sequence, previous) if rehash else None

    def test_restart_preserves_originals_duplicates_conflicts_rejections_and_replay(self):
        inputs = self.bundle("first")
        formatted = (json.dumps(json.loads(inputs[0]), indent=2) + "\n").encode()
        originals = (formatted, *inputs)
        first = self.submit("first", originals)
        self.assertEqual(first.read()["decision"]["status"], "accepted")
        self.assertTrue(first.read()["validation"]["inputs"][1]["duplicate"])
        malformed = (b"\xff\0\r\n", b"{broken", b"")
        self.submit("broken", malformed)
        self.submit("first", inputs)
        conflict = self.bundle("conflict")
        debit, _ = parse_claim(conflict[0])
        debit["balance_after"] -= 1
        extra = encode_claim(debit, self.sources["alice-debit"].key)
        self.submit("conflict", (*conflict, extra))
        last = self.submit("bad event selector", (b"bad event retained",))
        reopened = DecisionHistory(self.path)
        audit = reopened.replay(self.policy, expected=last.reference)
        self.assertEqual([entry.read()["decision"]["status"] for entry in audit.decisions],
                         ["accepted", "rejected", "exact_replay", "rejected", "rejected"])
        for entry, expected in zip(audit.decisions,
                                   (originals, malformed, inputs, (*conflict, extra), (b"bad event retained",))):
            self.assertEqual(tuple(bytes.fromhex(raw) for raw in entry.read()["original_inputs_hex"]),
                             expected)
        self.assertIn("conflicting claims from alice-debit",
                      audit.decisions[3].read()["validation"]["findings"])
        self.assertEqual(audit.state.reference.sequence, 1)
        self.assertEqual(dict(audit.state.balances), {"Alice": 750, "Bob": 350})
        self.assertEqual([entry.reference.sequence for entry in audit.decisions], list(range(1, 6)))
        for entry in audit.decisions[1:]:
            record = entry.read()
            self.assertEqual(record["prior_state"], record["resulting_state"])

    def test_replay_matches_task_010_accepted_state_and_rejected_results(self):
        state = StateStore.create(self.root / "operations.sqlite", self.policy.registry, self.initial)
        cases = (
            ("first", self.bundle("first")),
            ("stale", self.bundle("stale")),
            ("first", self.bundle("first", 100, (750, 350))),
            ("next", self.bundle("next", 50, (750, 350))),
        )
        for event, inputs in cases:
            expected = state.submit(event, inputs)
            entry = self.submit(event, inputs)
            self.assertEqual(entry.read()["decision"], {
                "status": expected.status, "reason": expected.reason,
                "isolated_classification": expected.isolated_classification,
            })
        audit = self.store.replay(self.policy, expected=entry.reference)
        self.assertEqual(audit.state, state.verify())
        self.assertEqual(audit, self.store.verify_structure(entry.reference))

    def test_interruption_after_insert_leaves_no_partial_decision_or_state(self):
        actual_append = self.store._append
        before = self.store.verify_structure(self.genesis)

        def interrupt(db, entry):
            actual_append(db, entry)
            self.assertEqual(db.execute("SELECT count(*) FROM decisions").fetchone(), (1,))
            raise OSError("simulated interruption")

        with patch.object(self.store, "_append", side_effect=interrupt):
            with self.assertRaisesRegex(OSError, "simulated interruption"):
                self.submit("first")
        self.assertEqual(self.store.verify_structure(self.genesis), before)
        self.assertEqual(self.submit("first").read()["decision"]["status"], "accepted")

    def test_concurrent_submissions_record_both_outcomes_in_commit_order(self):
        barrier = Barrier(2)

        def spend(event):
            inputs = self.bundle(event, 700)
            barrier.wait(timeout=5)
            return DecisionHistory(self.path).submit(event, inputs, self.policy)

        with ThreadPoolExecutor(max_workers=2) as workers:
            entries = sorted(workers.map(spend, ("east", "west")), key=lambda entry: entry.reference.sequence)
        self.assertEqual([entry.read()["decision"]["status"] for entry in entries], ["accepted", "rejected"])
        self.assertEqual(entries[1].read()["previous_decision_digest"], entries[0].reference.digest)
        self.assertEqual(entries[1].read()["prior_state"], entries[0].read()["resulting_state"])
        replay = self.store.replay(self.policy, expected=entries[1].reference)
        self.assertEqual(dict(replay.state.balances), {"Alice": 300, "Bob": 800})

    def test_changed_input_bytes_fail_hash_verification(self):
        entry = self.submit("first")
        self.rewrite(lambda _, record: record["original_inputs_hex"].__setitem__(0, "00"))
        with self.assertRaisesRegex(StateIntegrityError, "invalid decision chain"):
            self.store.verify_structure(entry.reference)

    def test_changed_balance_fails_even_if_decision_is_rehashed(self):
        self.submit("first")
        forged = self.rewrite(lambda _, record: record["resulting_balances"].__setitem__("Alice", 751),
                              rehash=True)
        with self.assertRaisesRegex(StateIntegrityError, "invalid resulting accepted state commitment"):
            self.store.verify_structure(forged)

    def test_rehashed_consistent_balance_commitment_still_fails_semantic_replay(self):
        self.submit("first")

        def change(_, record):
            record["resulting_balances"] = {"Alice": 751, "Bob": 349}
            prior = StateReference(**record["prior_state"])
            _, result = transition_payload(prior, record["requested_event"], record["evidence_commitment"],
                                           record["resulting_balances"])
            record["resulting_state"]["commitment"] = result.commitment

        forged = self.rewrite(change, rehash=True)
        self.assertEqual(dict(self.store.verify_structure(forged).state.balances), {"Alice": 751, "Bob": 349})
        with self.assertRaisesRegex(ReplayError, "semantic replay disagrees at submission 1"):
            self.store.replay(self.policy, expected=forged)

    def conflicting_findings_pin(self):
        self.submit("bad", (b"malformed evidence",))

        def change(_, record):
            record["validation"]["inputs"][0]["structural"] = "valid"

        head = self.rewrite(change, rehash=True)
        self.assertEqual(self.store.verify_structure(head).reference, head)
        return head

    def assert_semantic_shortcut_detected(self, head):
        with self.assertRaisesRegex(ReplayError, "semantic replay disagrees at submission 1"):
            self.store.replay(self.policy, expected=head)

    def test_rehashed_validation_findings_pass_structure_but_fail_semantic_replay(self):
        self.assert_semantic_shortcut_detected(self.conflicting_findings_pin())

    def test_negative_control_bypassing_semantic_revalidation_trips_assertion(self):
        head = self.conflicting_findings_pin()

        def accept_stored_findings(_policy, *, expected):
            return self.store.verify_structure(expected)

        with patch.object(self.store, "replay", side_effect=accept_stored_findings):
            with self.assertRaisesRegex(AssertionError, "ReplayError not raised"):
                self.assert_semantic_shortcut_detected(head)

    def test_fully_rehashed_alternate_history_fails_authentic_pin(self):
        self.submit("first")
        latest = self.submit("bad", (b"malformed original",))
        forged_head = self.rewrite(
            lambda sequence, record: record["original_inputs_hex"].__setitem__(0, b"malformed alternate".hex())
            if sequence == 2 else None,
            rehash=True,
        )
        self.assertNotEqual(forged_head, latest.reference)
        self.assertEqual(self.store.verify_structure(forged_head).reference, forged_head)
        with self.assertRaisesRegex(StateIntegrityError, "independently retained reference"):
            self.store.replay(self.policy, expected=latest.reference)

    def test_missing_submissions_fail_against_latest_pin(self):
        self.submit("first")
        second = self.submit("bad", (b"broken",))
        third = self.submit("retry", ())
        self.edit("DELETE FROM decisions WHERE sequence=?", (third.reference.sequence,))
        self.assertEqual(self.store.verify_structure(None).reference, second.reference)
        with self.assertRaisesRegex(StateIntegrityError, "independently retained reference"):
            self.store.verify_structure(third.reference)
        self.edit("DELETE FROM decisions WHERE sequence=1")
        with self.assertRaisesRegex(StateIntegrityError, "invalid decision chain"):
            self.store.verify_structure(None)

    def test_wrong_policy_or_keys_fail_even_without_using_the_changed_key(self):
        latest = self.submit("bad", ())
        wrong_sources = dict(self.sources)
        unused = wrong_sources["unused-settler"]
        wrong_sources["unused-settler"] = replace(unused, key=b"different-synthetic-key".ljust(32, b"!"))
        changed_key = HistoricalPolicy(self.initial, wrong_sources)
        with self.assertRaisesRegex(ReplayError, "historical keys differ"):
            self.store.replay(changed_key, expected=latest.reference)
        with self.assertRaisesRegex(ReplayError, "historical keys differ"):
            self.store.submit("bad", (), changed_key)
        wrong_sources["unused-settler"] = replace(unused, provenance_domain="other")
        with self.assertRaisesRegex(ReplayError, "policy differs"):
            self.store.replay(HistoricalPolicy(self.initial, wrong_sources), expected=latest.reference)
        new_initial = replace(self.initial, accounts=(
            replace(self.initial.accounts[0], balance=999), self.initial.accounts[1],
        ))
        with self.assertRaisesRegex(ReplayError, "policy differs"):
            self.store.replay(HistoricalPolicy(new_initial, self.sources), expected=latest.reference)
        self.assertEqual(self.store.verify_structure(latest.reference).reference, latest.reference)

    def test_no_secret_keys_in_policy_or_persistence(self):
        entry = self.submit("first")
        with closing(sqlite3.connect(self.path)) as db:
            payload, confirmation = db.execute("SELECT * FROM policy").fetchone()
        fields = json.loads(payload)
        self.assertEqual(fields["sources"]["settler"], {"role": "settlement", "provenance_domain": "settler"})
        self.assertEqual(fields["initial_commitment"], self.initial.digest)
        self.assertEqual(len(confirmation), 64)
        for source in self.sources.values():
            self.assertNotIn(source.key, self.path.read_bytes())
            self.assertNotIn(source.key.hex().encode(), self.path.read_bytes())
            self.assertNotIn(source.key.hex().encode(), entry.payload)

    def test_rollback_without_pin_preserves_internally_replayable_prefix(self):
        first = self.submit("first")
        backup = self.root / "backup.sqlite"
        shutil.copyfile(self.path, backup)
        latest = self.submit("second", self.bundle("second", 100, (750, 350)))
        shutil.copyfile(backup, self.path)
        self.assertEqual(self.store.replay(self.policy, expected=None).reference, first.reference)
        with self.assertRaisesRegex(StateIntegrityError, "independently retained reference"):
            self.store.replay(self.policy, expected=latest.reference)

    def test_cli_replays_after_source_and_operational_databases_removed(self):
        run = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True,
                             timeout=8, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(run.stdout)
        self.assertTrue(report["source_and_operational_databases_removed"])
        self.assertEqual(report["replayed_decisions"], ["accepted", "rejected", "exact_replay", "accepted"])
        self.assertEqual(report["malformed_originals_recovered_hex"], ["ff", "ff"])
        self.assertEqual(report["accepted_balances"], {"Alice": 700, "Bob": 400})
        self.assertFalse(report["last_accepted_event_in_external_fixture"])

    def test_replay_does_not_use_fixture_generation_or_operational_store(self):
        latest = self.submit("present")
        with (
            patch("decision_history.synthetic_bundle", side_effect=AssertionError("fixture generation")),
            patch.object(StateStore, "submit", side_effect=AssertionError("operational submit")),
            patch.object(StateStore, "verify", side_effect=AssertionError("operational read")),
        ):
            result = DecisionHistory(self.path).replay(self.policy, expected=latest.reference)
        self.assertEqual(dict(result.state.balances), {"Alice": 750, "Bob": 350})


if __name__ == "__main__":
    unittest.main()
