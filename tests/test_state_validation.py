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

from input_validation import Source, SourceRegistry, claim_digest, encode_claim, parse_claim
from state_validation import (
    CORROBORATED, SCHEMA, Account, InitialState, StateIntegrityError, StateReference, StateStore,
    synthetic_bundle,
)


SCRIPT = Path(__file__).resolve().parents[1] / "state_validation.py"


class StateValidationTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "state.sqlite"
        self.registry = SourceRegistry({
            name: Source(role, sha256(f"synthetic-test:{name}".encode()).digest(), name)
            for name, role in (("alice-debit", "sender"), ("alice-credit", "receiver"),
                               ("bob-debit", "sender"), ("bob-credit", "receiver"),
                               ("settler", "settlement"), ("other-settler", "settlement"))
        })
        self.initial = InitialState((
            Account("Bob", "USD", 100, "bob-debit", "bob-credit"),
            Account("Alice", "USD", 1000, "alice-debit", "alice-credit"),
        ), ("settler",))
        self.store = StateStore.create(self.path, self.registry, self.initial)

    def bundle(self, event, amount=250, prior=(1000, 100), *,
               parties=("Alice", "Bob"), sources=("alice-debit", "bob-credit", "settler")):
        return synthetic_bundle(event, *parties, amount, prior, sources, self.registry)

    def sign(self, claim):
        return encode_claim(claim, self.registry.get(claim["source_id"]).key)

    def test_initial_state_is_external_and_the_commitment_pins_policy(self):
        genesis = self.store.verify()
        self.assertEqual(dict(genesis.balances), {"Alice": 1000, "Bob": 100})
        self.assertEqual(genesis.reference, StateReference(0, self.initial.digest))
        self.assertEqual(replace(self.initial, accounts=self.initial.accounts[::-1]).digest,
                         self.initial.digest)
        with self.assertRaisesRegex(StateIntegrityError, "trusted initial state"):
            StateStore(self.path, self.registry, "0" * 64).verify()
        wrong = replace(self.initial, accounts=(replace(self.initial.accounts[0], sender_source="settler"),
                                                self.initial.accounts[1]))
        with self.assertRaisesRegex(ValueError, "not configured for sender"):
            StateStore.create(self.root / "wrong.sqlite", self.registry, wrong)

    def test_sequential_transfers_and_restart_preserve_balances_and_replay_history(self):
        first = self.bundle("first")
        first_result = self.store.submit("first", first)
        self.assertEqual(first_result.status, "accepted")
        second = self.store.submit("second", self.bundle("second", 400, (750, 350)),
                                   expected=first_result.reference)
        self.assertEqual(second.status, "accepted")
        reopened = StateStore(self.path, self.registry, self.initial.digest)
        state = reopened.verify(second.reference)
        self.assertEqual(dict(state.balances), {"Alice": 350, "Bob": 750})
        self.assertEqual(reopened.submit("first", first).status, "exact_replay")
        self.assertEqual(reopened.verify(), state)

    def assert_fabricated_prior_rejected(self):
        prior = self.store.verify()
        result = self.store.submit("fiction", self.bundle("fiction", 200, (1200, 400)))
        self.assertEqual(result.isolated_classification, CORROBORATED)
        self.assertEqual(result.status, "rejected")
        self.assertIn("claimed prior", result.reason)
        self.assertEqual(self.store.verify(), prior)

    def test_consistent_fabricated_prior_is_rejected(self):
        self.assert_fabricated_prior_rejected()

    def test_negative_control_trusting_claimed_prior_trips_rejection_assertions(self):
        def trust_incoming(balances, sender, receiver):
            return {**balances, sender["sender"]: sender["balance_after"],
                    sender["receiver"]: receiver["balance_after"]}

        with patch("state_validation.checked_balances", side_effect=trust_incoming):
            with self.assertRaisesRegex(AssertionError, "accepted"):
                self.assert_fabricated_prior_rejected()

    def test_obsolete_prior_and_missing_transitions_are_rejected(self):
        result = self.store.submit("late", self.bundle("late", 100, (750, 350)))
        self.assertEqual(result.isolated_classification, CORROBORATED)
        self.assertIn("claimed prior", result.reason)
        self.store.submit("first", self.bundle("first"))
        prior = self.store.verify()
        result = self.store.submit("obsolete", self.bundle("obsolete", 100))
        self.assertEqual(result.status, "rejected")
        self.assertIn("claimed prior", result.reason)
        self.assertEqual(self.store.verify(), prior)

    def test_incorrect_result_is_rejected_even_if_isolated_consequence_check_is_bypassed(self):
        debit, credit, settlement = [parse_claim(raw)[0] for raw in self.bundle("wrong")]
        credit["balance_after"] = 351
        settlement["dependencies"]["receiver"] = claim_digest(credit)
        bundle = [self.sign(claim) for claim in (debit, credit, settlement)]
        before = self.store.verify()
        initial = self.store.submit("wrong", bundle)
        self.assertEqual((initial.status, initial.isolated_classification), ("rejected", "conflicting"))
        with patch("input_validation.consequence_findings", return_value=()):
            result = self.store.submit("wrong", bundle)
        self.assertEqual(result.isolated_classification, CORROBORATED)
        self.assertEqual(result.status, "rejected")
        self.assertIn("claimed resulting balances", result.reason)
        self.assertEqual(self.store.verify(), before)

    def test_account_specific_sender_receiver_and_settlement_authorizations(self):
        for sources in (
            ("bob-debit", "bob-credit", "settler"),
            ("alice-debit", "alice-credit", "settler"),
            ("alice-debit", "bob-credit", "other-settler"),
        ):
            with self.subTest(sources=sources):
                result = self.store.submit("wrong", self.bundle("wrong", sources=sources))
                self.assertEqual(result.isolated_classification, CORROBORATED)
                self.assertEqual(result.status, "rejected")
                self.assertIn("not authorized", result.reason)
        self.assertEqual(self.store.verify().reference.sequence, 0)

    def test_currency_mismatch_and_invalid_input_leave_state_unchanged(self):
        claims = [parse_claim(raw)[0] for raw in self.bundle("euros")]
        for claim in claims:
            claim["currency"] = "EUR"
        claims[2]["dependencies"] = {"sender": claim_digest(claims[0]), "receiver": claim_digest(claims[1])}
        before = self.store.verify()
        result = self.store.submit("euros", [self.sign(claim) for claim in claims])
        self.assertEqual(result.isolated_classification, CORROBORATED)
        self.assertIn("currency differs", result.reason)
        self.assertEqual(self.store.submit("invalid", [b"{malformed"]).status, "rejected")
        self.assertEqual(self.store.verify(), before)

    def assert_exact_replay_blocked_after_balances_return(self, store):
        original = self.bundle("original")
        self.assertEqual(store.submit("original", original).status, "accepted")
        refund = self.bundle("refund", 250, (350, 750), parties=("Bob", "Alice"),
                             sources=("bob-debit", "alice-credit", "settler"))
        self.assertEqual(store.submit("refund", refund).status, "accepted")
        before = store.verify()
        equivalent = [json.dumps(json.loads(raw), indent=2).encode() for raw in reversed(original)]
        self.assertEqual(store.submit("original", equivalent + equivalent[:1]).status, "exact_replay")
        self.assertEqual(store.verify(), before)

    def test_exact_replay_cannot_spend_twice_even_after_balances_return(self):
        self.assert_exact_replay_blocked_after_balances_return(self.store)

    def test_negative_control_bypassing_replay_guard_and_unique_index_trips_assertions(self):
        with patch("state_validation.SCHEMA", SCHEMA.replace("event_id TEXT NOT NULL UNIQUE",
                                                            "event_id TEXT NOT NULL")):
            fault = StateStore.create(self.root / "fault.sqlite", self.registry, self.initial)
        with patch("state_validation.check_replay", return_value=None):
            with self.assertRaisesRegex(AssertionError, "accepted"):
                self.assert_exact_replay_blocked_after_balances_return(fault)

    def test_conflicting_reuse_is_reported_before_state_checks(self):
        self.store.submit("same", self.bundle("same"))
        before = self.store.verify()
        result = self.store.submit("same", self.bundle("same", 100, (750, 350)))
        self.assertEqual(result.status, "conflicting_event_reuse")
        self.assertEqual(self.store.verify(), before)

    def test_concurrent_transfers_share_one_atomic_available_balance(self):
        ready = Barrier(2)

        def spend(event):
            competing_store = StateStore(self.path, self.registry, self.initial.digest)
            claims = self.bundle(event, 700)
            ready.wait(timeout=5)
            return competing_store.submit(event, claims)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(spend, ("first", "second")))
        self.assertEqual(sorted(result.status for result in outcomes), ["accepted", "rejected"])
        self.assertIn("insufficient retained funds", next(r.reason for r in outcomes if r.status == "rejected"))
        self.assertEqual(self.store.verify().reference.sequence, 1)
        self.assertEqual(dict(self.store.verify().balances), {"Alice": 300, "Bob": 800})

    def test_interruption_after_write_leaves_no_event_or_balance_change(self):
        original_append = self.store._append

        def append_then_fail(db, *arguments):
            original_append(db, *arguments)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM transitions").fetchone(), (1,))
            raise OSError("simulated interruption")

        before = self.store.verify()
        event = self.bundle("interrupted")
        with patch.object(self.store, "_append", side_effect=append_then_fail):
            with self.assertRaisesRegex(OSError, "simulated interruption"):
                self.store.submit("interrupted", event)
        self.assertEqual(self.store.verify(), before)
        self.assertEqual(self.store.submit("interrupted", event).status, "accepted")

    def test_independent_recomputation_of_initial_evidence_and_transition_commitments(self):
        bundle = self.bundle("first")
        first = self.store.submit("first", bundle)
        self.store.submit("second", self.bundle("second", 100, (750, 350)))

        def canonical(value):
            return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()

        with closing(sqlite3.connect(self.path)) as db:
            initial, digest = db.execute("SELECT payload, commitment FROM initial_state").fetchone()
            self.assertEqual(initial, canonical(json.loads(initial)))
            self.assertEqual(digest, sha256(b"IndependentWitness/state-validation/v1/initial\0" + initial).hexdigest())
            self.assertEqual(digest, self.initial.digest)
            rows = db.execute("SELECT payload, commitment FROM transitions ORDER BY sequence").fetchall()
        evidence = {}
        for raw in bundle:
            claim = json.loads(raw)["claim"]
            evidence[claim["role"]] = sha256(
                b"IndependentWitness/input-validation/v1/claim-digest\0" + canonical(claim)
            ).hexdigest()
        self.assertEqual(json.loads(rows[0][0])["evidence_commitment"], sha256(
            b"IndependentWitness/state-validation/v1/evidence\0" + canonical(evidence)
        ).hexdigest())
        for sequence, (raw, stored) in enumerate(rows, 1):
            value = json.loads(raw)
            self.assertEqual(value["previous_commitment"], digest)
            self.assertEqual(value["sequence"], sequence)
            self.assertEqual(raw, canonical(value))
            digest = sha256(b"IndependentWitness/state-validation/v1/transition\0" + raw).hexdigest()
            self.assertEqual(digest, stored)
        self.assertEqual(rows[0][1], first.reference.commitment)
        self.assertEqual(digest, self.store.verify().reference.commitment)

    def test_removing_a_transition_breaks_chain_verification_and_blocks_writes(self):
        self.store.submit("first", self.bundle("first"))
        self.store.submit("second", self.bundle("second", 100, (750, 350)))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM transitions WHERE sequence=1")
        with self.assertRaisesRegex(StateIntegrityError, "invalid retained transition chain"):
            self.store.verify()
        with self.assertRaisesRegex(StateIntegrityError, "invalid retained transition chain"):
            self.store.submit("later", self.bundle("later"))

    def test_rollback_is_detected_with_independent_head_but_reopens_replay_without_it(self):
        backup = self.root / "before.sqlite"
        shutil.copyfile(self.path, backup)
        original = self.bundle("first")
        accepted = self.store.submit("first", original)
        self.assertEqual(self.store.submit("first", original).status, "exact_replay")
        shutil.copyfile(backup, self.path)
        self.assertEqual(self.store.verify().reference.sequence, 0)
        with self.assertRaisesRegex(StateIntegrityError, "independently retained reference"):
            self.store.verify(accepted.reference)
        with self.assertRaisesRegex(StateIntegrityError, "independently retained reference"):
            self.store.submit("first", original, expected=accepted.reference)
        self.assertEqual(self.store.submit("first", original).status, "accepted")

    def test_cli_comparisons_include_a_consistent_false_external_event(self):
        run = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True,
                             check=False, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)
        results = json.loads(run.stdout)
        for case in ("genuine_first", "genuine_second", "false_external_event",
                     "rollback_without_retained_head"):
            self.assertEqual(results[case]["continuity"], "accepted")
        self.assertIs(results["false_external_event"]["occurred_in_external_fixture"], False)
        for case in ("obsolete_balance", "fabricated_prior", "unauthorized_account", "missing_transition"):
            self.assertEqual(results[case]["isolated"], CORROBORATED)
            self.assertEqual(results[case]["continuity"], "rejected")
        self.assertEqual(results["exact_replay"]["continuity"], "exact_replay")
        self.assertEqual(results["conflicting_reuse"]["continuity"], "conflicting_event_reuse")
        self.assertEqual(results["rollback_with_retained_head"]["continuity"], "blocked")
        self.assertEqual(results["concurrent_spends"]["balances"], {"Alice": 300, "Bob": 800})


if __name__ == "__main__":
    unittest.main()
