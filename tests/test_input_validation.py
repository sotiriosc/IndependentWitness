from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from independent_witness import canonical_json
from input_validation import (
    ROLES, Source, SourceRegistry, claim_digest, encode_claim, experiment, validate_event,
)


SCRIPT = Path(__file__).resolve().parents[1] / "input_validation.py"
CORROBORATED = "corroborated_under_configured_assumptions"
INVALID = "invalid_or_unauthenticated"


class InputValidationTests(unittest.TestCase):
    def setUp(self):
        self.sources = {
            role: Source(role, sha256(f"public-test-key:{role}".encode()).digest(), f"domain-{role}")
            for role in ROLES
        }
        self.registry = SourceRegistry(self.sources)

    def claims(self, event="event-1", *, sender=None, receiver=None, settlement=None):
        common = {
            "version": 1, "event_id": event, "sender": "Alice", "receiver": "Bob",
            "amount_cents": 250, "currency": "USD",
        }
        debit = {
            **common, "source_id": "sender", "role": "sender", "dependencies": {},
            "authorized": True, "balance_before": 1000, "balance_after": 750, **(sender or {}),
        }
        credit = {
            **common, "source_id": "receiver", "role": "receiver", "dependencies": {},
            "balance_before": 100, "balance_after": 350, **(receiver or {}),
        }
        execution = {
            **common, "source_id": "settlement", "role": "settlement", "executed": True,
            "dependencies": {"sender": claim_digest(debit), "receiver": claim_digest(credit)},
            **(settlement or {}),
        }
        return debit, credit, execution

    def encode(self, claims):
        return [encode_claim(claim, self.sources[claim["source_id"]].key) for claim in claims]

    def assess(self, claims, event="event-1"):
        return validate_event(event, self.encode(claims), self.registry)

    def test_independent_sender_receiver_and_settlement_are_corroborated(self):
        result = self.assess(self.claims())
        self.assertEqual(result.classification, CORROBORATED)
        self.assertEqual(result.provenance, "distinct_configured_domains")
        self.assertEqual(result.agreement, "agreement")
        self.assertEqual(result.causal_consistency, "consistent")
        self.assertEqual(result.findings, ())
        for claim in result.inputs:
            self.assertEqual((claim.structural, claim.authentication, claim.authorization),
                             ("valid", "valid", "authorized"))

    def test_distinct_keys_from_same_upstream_are_insufficient(self):
        shared = SourceRegistry({name: Source(source.role, source.key, "upstream")
                                 for name, source in self.sources.items()})
        result = validate_event("event-1", self.encode(self.claims()), shared)
        self.assertEqual(result.classification, "insufficient")
        self.assertEqual(result.provenance, "shared_configured_domain")
        self.assertEqual(result.causal_consistency, "consistent")

    def test_registry_snapshots_configuration_and_rejects_shared_keys(self):
        originally_configured = dict(self.sources)
        registry = SourceRegistry(originally_configured)
        originally_configured.clear()
        self.assertEqual(registry.get("sender"), self.sources["sender"])
        with self.assertRaisesRegex(ValueError, "keys must be distinct"):
            SourceRegistry({
                "sender": self.sources["sender"],
                "receiver": Source("receiver", self.sources["sender"].key, "other-domain"),
            })

    def test_missing_participant_is_insufficient(self):
        result = self.assess(self.claims()[::2])
        self.assertEqual(result.classification, "insufficient")
        self.assertIn("expected one admissible receiver claim, found 0", result.findings)

    def test_single_authenticated_fabricated_amount_conflicts(self):
        result = self.assess(self.claims(settlement={"amount_cents": 400}))
        self.assertEqual(result.inputs[2].authentication, "valid")
        self.assertEqual(result.classification, "conflicting")
        self.assertIn("claims disagree on amount_cents", result.findings)

    def test_mismatched_parties_and_currency_are_detected(self):
        for field, value in (("sender", "Carol"), ("receiver", "Dave"), ("currency", "EUR")):
            with self.subTest(field=field):
                result = self.assess(self.claims(receiver={field: value}))
                self.assertEqual(result.classification, "conflicting")
                self.assertIn(f"claims disagree on {field}", result.findings)

    def assert_wrong_key_rejected(self):
        originals = self.encode(self.claims())
        originals[0] = encode_claim(self.claims()[0], b"wrong synthetic key".ljust(32, b"0"))
        result = validate_event("event-1", originals, self.registry)
        self.assertEqual(result.classification, INVALID)
        self.assertEqual(result.inputs[0].authentication, "invalid")
        self.assertEqual(result.inputs[0].authorization, "authorized")

    def test_wrong_key_rejected(self):
        self.assert_wrong_key_rejected()

    def test_authentication_negative_control_trips_wrong_key_assertions(self):
        with patch("input_validation.authenticate", return_value=True):
            with self.assertRaisesRegex(AssertionError, CORROBORATED):
                self.assert_wrong_key_rejected()

    def test_authenticates_exact_content_even_when_original_formatting_differs(self):
        originals = self.encode(self.claims())
        formatted = (json.dumps(json.loads(originals[0]), indent=2) + "\n").encode()
        result = validate_event("event-1", [formatted, *originals[1:]], self.registry)
        self.assertEqual(result.classification, CORROBORATED)
        self.assertEqual(result.inputs[0].original, formatted)
        altered = json.loads(formatted)
        altered["claim"]["balance_before"] += 1
        result = validate_event("event-1", [canonical_json(altered), *originals[1:]], self.registry)
        self.assertEqual(result.classification, INVALID)
        self.assertEqual(result.inputs[0].authentication, "invalid")

    def test_unknown_source_and_known_key_with_unauthorized_role_are_rejected(self):
        debit, credit, execution = self.claims()
        unknown = encode_claim({**debit, "source_id": "unknown"}, self.sources["sender"].key)
        unauthorized = encode_claim({**credit, "source_id": "sender"}, self.sources["sender"].key)
        result = validate_event("event-1", [unknown, unauthorized, *self.encode([execution])],
                                self.registry)
        self.assertEqual(result.classification, INVALID)
        self.assertEqual(result.inputs[0].authorization, "unknown_source")
        self.assertEqual(result.inputs[1].authentication, "valid")
        self.assertEqual(result.inputs[1].authorization, "unauthorized")

    def test_submitter_cannot_declare_trusted_provenance_in_claim(self):
        debit, credit, execution = self.claims()
        result = self.assess([{**debit, "provenance_domain": "trusted"}, credit, execution])
        self.assertEqual(result.classification, INVALID)
        self.assertEqual(result.inputs[0].structural, "invalid")

    def assert_debit_rejected(self):
        result = self.assess(self.claims(sender={"balance_after": 775}))
        self.assertEqual(result.classification, "conflicting")
        self.assertEqual(result.causal_consistency, "conflict")
        self.assertIn("debit differs from stated amount", result.findings)
        self.assertIn("funds are not conserved", result.findings)

    def test_incorrect_debit_rejected(self):
        self.assert_debit_rejected()

    def test_causality_negative_control_trips_debit_assertions(self):
        with patch("input_validation.consequence_findings", return_value=()):
            with self.assertRaisesRegex(AssertionError, CORROBORATED):
                self.assert_debit_rejected()

    def test_incorrect_credit_and_impossible_balances_are_detected(self):
        difference = self.assess(self.claims(receiver={"balance_after": 360}))
        self.assertEqual(difference.classification, "conflicting")
        self.assertIn("credit differs from stated amount", difference.findings)
        self.assertIn("funds are not conserved", difference.findings)
        overdraft = self.assess(self.claims(sender={"balance_before": 100, "balance_after": -150}))
        self.assertEqual(overdraft.classification, "conflicting")
        self.assertEqual(overdraft.findings, ("balance falls below zero",))

    def test_sender_denial_and_failed_execution_preclude_corroboration(self):
        result = self.assess(self.claims(sender={"authorized": False}, settlement={"executed": False}))
        self.assertEqual(result.classification, "conflicting")
        self.assertEqual(result.findings, ("sender did not authorize transfer",
                                           "settlement did not report execution"))

    def test_duplicates_do_not_add_assurance_and_all_bytes_are_saved(self):
        originals = self.encode(self.claims())
        repeated = [originals[0], originals[0],
                    json.dumps(json.loads(originals[0]), indent=2).encode()]
        result = validate_event("event-1", repeated, self.registry)
        self.assertEqual(result.classification, "insufficient")
        self.assertEqual([finding.duplicate for finding in result.inputs], [False, True, True])
        self.assertEqual([finding.original for finding in result.inputs], repeated)
        self.assertEqual(validate_event("event-1", originals + repeated, self.registry).classification,
                         CORROBORATED)

    def test_cross_event_replay_is_rejected_despite_valid_authentication(self):
        debit = self.claims("earlier")[0]
        _, credit, execution = self.claims()
        result = self.assess((debit, credit, execution))
        self.assertEqual(result.classification, INVALID)
        self.assertEqual(result.inputs[0].authentication, "valid")
        self.assertEqual(result.inputs[0].event_binding, "different_event")

    def test_substituted_settlement_dependency_is_rejected(self):
        debit, credit, execution = self.claims()
        earlier_debit = self.claims("earlier")[0]
        execution["dependencies"]["sender"] = claim_digest(earlier_debit)
        result = self.assess((debit, credit, execution))
        self.assertEqual(result.classification, "conflicting")
        self.assertIn("settlement dependency does not match sender claim", result.findings)

    def test_conflicting_same_source_claims_are_preserved_and_reported(self):
        debit, credit, execution = self.claims()
        originals = self.encode([debit, replace_balance(debit), credit, execution])
        result = validate_event("event-1", originals, self.registry)
        self.assertEqual(result.classification, "conflicting")
        self.assertIn("conflicting claims from sender", result.findings)
        self.assertEqual([finding.original for finding in result.inputs], originals)
        self.assertEqual([finding.authentication for finding in result.inputs[:2]], ["valid", "valid"])

    def test_invalid_original_bytes_are_preserved(self):
        originals = [b"\xff\x00", b'{"claim":1,"claim":2}', b"{not JSON"]
        result = validate_event("event-1", originals, self.registry)
        self.assertEqual(result.classification, INVALID)
        self.assertEqual([finding.original for finding in result.inputs], originals)
        self.assertTrue(all(finding.structural == "invalid" for finding in result.inputs))

    def test_colluding_sources_can_corroborate_a_false_non_event(self):
        report = experiment()
        colluding = report["colluding"]
        self.assertFalse(colluding["matches_ground_truth"])
        self.assertEqual(colluding["C_with_consequences"]["classification"], CORROBORATED)
        self.assertEqual(colluding["C_with_consequences"]["causal_consistency"], "consistent")

    def test_cli_controls_and_original_hex_report(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--details"], capture_output=True,
                                text=True, timeout=5, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        for case, truth, causal in (("genuine", True, CORROBORATED),
                                    ("misstated", False, "conflicting"),
                                    ("colluding", False, CORROBORATED)):
            row = report[case]
            self.assertIs(row["matches_ground_truth"], truth)
            self.assertEqual(row["A_replicated"]["classification"], "insufficient")
            self.assertEqual(row["B_authenticated_agreement"]["classification"], CORROBORATED)
            self.assertEqual(row["C_with_consequences"]["classification"], causal)
            for item in row["C_with_consequences"]["inputs"]:
                envelope = json.loads(bytes.fromhex(item["original_hex"]))
                self.assertEqual(envelope["claim"]["event_id"], case)
                self.assertNotIn("provenance_domain", envelope["claim"])


def replace_balance(claim):
    return {**claim, "balance_after": claim["balance_after"] - 1}


if __name__ == "__main__":
    unittest.main()
