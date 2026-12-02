"""Validate provenance and consistency of synthetic transfer evidence."""

import argparse
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import hmac
import json
import re
import secrets
from types import MappingProxyType
from typing import Iterable, Mapping

from independent_witness import canonical_json, unique_object


VERSION = 1
DOMAIN = b"IndependentWitness/input-validation/v1/"
ROLES = ("sender", "receiver", "settlement")
TERMS = ("event_id", "sender", "receiver", "amount_cents", "currency")
COMMON = {"version", "source_id", "role", "dependencies", *TERMS}
BALANCES = {"balance_before", "balance_after"}
ROLE_FIELDS = {
    "sender": BALANCES | {"authorized"},
    "receiver": BALANCES,
    "settlement": {"executed"},
}


def identifier(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", value) is not None


def hex_digest(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


@dataclass(frozen=True)
class Source:
    role: str
    key: bytes = field(repr=False)
    provenance_domain: str

    def __post_init__(self):
        if self.role not in ROLES or not identifier(self.provenance_domain):
            raise ValueError("invalid source role or provenance domain")
        if not isinstance(self.key, bytes) or len(self.key) < 32:
            raise ValueError("source keys must contain at least 32 bytes")


class SourceRegistry:
    """Configuration supplied by the verifier's trusted registry custodian."""

    def __init__(self, sources: Mapping[str, Source]):
        registry = dict(sources)
        if any(not identifier(source_id) or not isinstance(source, Source)
               for source_id, source in registry.items()):
            raise ValueError("invalid configured source")
        if len({source.key for source in registry.values()}) != len(registry):
            raise ValueError("source keys must be distinct")
        self._sources = MappingProxyType(registry)

    def get(self, source_id: str) -> Source | None:
        return self._sources.get(source_id)


@dataclass(frozen=True)
class InputFinding:
    original: bytes
    structural: str
    authentication: str = "not_checked"
    authorization: str = "not_checked"
    event_binding: str = "not_checked"
    source_id: str | None = None
    digest: str | None = None
    duplicate: bool = False
    detail: str | None = None


@dataclass(frozen=True)
class ValidationResult:
    classification: str
    provenance: str
    agreement: str
    causal_consistency: str
    findings: tuple[str, ...]
    inputs: tuple[InputFinding, ...]


def claim_digest(claim: dict) -> str:
    return sha256(DOMAIN + b"claim-digest\0" + canonical_json(claim)).hexdigest()


def claim_tag(claim: dict, key: bytes) -> str:
    return hmac.digest(key, DOMAIN + b"claim-auth\0" + canonical_json(claim), "sha256").hex()


def authenticate(claim: dict, tag: str, key: bytes) -> bool:
    return hmac.compare_digest(tag, claim_tag(claim, key))


def encode_claim(claim: dict, key: bytes) -> bytes:
    return canonical_json({"claim": claim, "tag": claim_tag(claim, key)})


def parse_claim(raw: bytes) -> tuple[dict, str]:
    envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(envelope, dict) or envelope.keys() != {"claim", "tag"}:
        raise ValueError("invalid claim envelope")
    claim, tag = envelope["claim"], envelope["tag"]
    if not isinstance(claim, dict) or not hex_digest(tag):
        raise ValueError("invalid claim or tag")
    role = claim.get("role")
    if role not in ROLES or claim.keys() != COMMON | ROLE_FIELDS[role]:
        raise ValueError("invalid claim role or fields")
    if type(claim["version"]) is not int or claim["version"] != VERSION:
        raise ValueError("unsupported claim version")
    if not all(identifier(claim[field]) for field in ("source_id", "event_id", "sender", "receiver")):
        raise ValueError("invalid source, event, or account identifier")
    if type(claim["amount_cents"]) is not int or claim["amount_cents"] <= 0:
        raise ValueError("amount must be a positive integer number of cents")
    currency = claim["currency"]
    if not isinstance(currency, str) or re.fullmatch(r"[A-Z]{3}", currency) is None:
        raise ValueError("invalid currency code")
    dependencies = claim["dependencies"]
    dependency_roles = {"sender", "receiver"} if role == "settlement" else set()
    if (not isinstance(dependencies, dict) or dependencies.keys() != dependency_roles
            or not all(hex_digest(digest) for digest in dependencies.values())):
        raise ValueError("invalid evidence dependencies")
    if role in ("sender", "receiver"):
        if not all(type(claim[field]) is int for field in BALANCES):
            raise ValueError("balances must be integer cents")
    if any(field in claim and type(claim[field]) is not bool for field in ("authorized", "executed")):
        raise ValueError("authorization and execution must be booleans")
    return claim, tag


def consequence_findings(roles: Mapping[str, dict]) -> tuple[str, ...]:
    sender, receiver, settlement = (roles[role] for role in ROLES)
    amount = settlement["amount_cents"]
    debit = sender["balance_before"] - sender["balance_after"]
    credit = receiver["balance_after"] - receiver["balance_before"]
    findings = []
    if not sender["authorized"]:
        findings.append("sender did not authorize transfer")
    if not settlement["executed"]:
        findings.append("settlement did not report execution")
    if sender["sender"] == sender["receiver"]:
        findings.append("self-transfer falls outside the synthetic model")
    if any(claim[field] < 0 for claim in (sender, receiver) for field in BALANCES):
        findings.append("balance falls below zero")
    if debit != amount:
        findings.append("debit differs from stated amount")
    if credit != amount:
        findings.append("credit differs from stated amount")
    if debit != credit:
        findings.append("funds are not conserved")
    for role in ("sender", "receiver"):
        if settlement["dependencies"][role] != claim_digest(roles[role]):
            findings.append(f"settlement dependency does not match {role} claim")
    return tuple(findings)


def validate_event(event_id: str, inputs: Iterable[bytes], registry: SourceRegistry, *,
                   check_consequences: bool = True) -> ValidationResult:
    """Assess one event. Disable consequence checks only for the agreement control."""
    if not identifier(event_id):
        raise ValueError("invalid expected event identity")
    admitted = {}
    input_findings = []
    invalid = False
    for raw in inputs:
        if not isinstance(raw, bytes):
            raise TypeError("original inputs must be byte strings")
        try:
            claim, tag = parse_claim(raw)
        except (ValueError, RecursionError) as exc:
            input_findings.append(InputFinding(raw, "invalid", detail=str(exc)))
            invalid = True
            continue
        source = registry.get(claim["source_id"])
        authenticated = source is not None and authenticate(claim, tag, source.key)
        authorized = source is not None and claim["role"] == source.role
        correct_event = claim["event_id"] == event_id
        eligible = authenticated and authorized and correct_event
        digest = claim_digest(claim)
        duplicate = eligible and digest in admitted
        if eligible and not duplicate:
            admitted[digest] = claim
        invalid |= not eligible
        input_findings.append(InputFinding(
            raw, "valid",
            "unknown_source" if source is None else "valid" if authenticated else "invalid",
            "unknown_source" if source is None else "authorized" if authorized else "unauthorized",
            "matched" if correct_event else "different_event",
            claim["source_id"], digest, duplicate,
        ))

    by_role = {role: [] for role in ROLES}
    by_source = {}
    for claim in admitted.values():
        by_role[claim["role"]].append(claim)
        by_source.setdefault(claim["source_id"], []).append(claim)
    findings = [f"conflicting claims from {source_id}" for source_id, claims in sorted(by_source.items())
                if len(claims) > 1]
    for field in TERMS:
        if len({claim[field] for claim in admitted.values()}) > 1:
            findings.append(f"claims disagree on {field}")
    for role, claims in by_role.items():
        facts = {canonical_json({field: claim[field] for field in ROLE_FIELDS[role] | {"dependencies"}})
                 for claim in claims}
        if len(facts) > 1:
            findings.append(f"claims disagree within {role} role")
    agreement = "conflict" if findings else "agreement" if len(admitted) > 1 else "insufficient"

    complete = all(len(claims) == 1 for claims in by_role.values())
    provenance = "insufficient"
    if complete:
        domains = {registry.get(claim["source_id"]).provenance_domain for claim in admitted.values()}
        if len(domains) == len(ROLES):
            provenance = "distinct_configured_domains"
        else:
            provenance = "shared_configured_domain"
            findings.append("required roles share a provenance domain")
    else:
        for role, claims in by_role.items():
            if len(claims) != 1:
                findings.append(f"expected one admissible {role} claim, found {len(claims)}")

    causal = "not_checked"
    if check_consequences and complete and agreement == "agreement":
        contradictions = consequence_findings({role: claims[0] for role, claims in by_role.items()})
        findings.extend(contradictions)
        causal = "conflict" if contradictions else "consistent"

    if agreement == "conflict" or causal == "conflict":
        classification = "conflicting"
    elif invalid:
        classification = "invalid_or_unauthenticated"
    elif provenance != "distinct_configured_domains":
        classification = "insufficient"
    else:
        classification = "corroborated_under_configured_assumptions"
    return ValidationResult(classification, provenance, agreement, causal, tuple(findings),
                            tuple(input_findings))


def experiment(details: bool = False) -> dict:
    source_ids = {role: f"synthetic-{role}" for role in ROLES}
    keys = {role: secrets.token_bytes(32) for role in ROLES}
    independent = SourceRegistry({
        source_ids[role]: Source(role, keys[role], f"domain-{role}") for role in ROLES
    })
    replicated = SourceRegistry({
        source_ids[role]: Source(role, keys[role], "one-upstream") for role in ROLES
    })
    # An independent simulator journal. The validator receives only the signed claims and registry.
    truth = {"genuine": ("ACC-A", "ACC-B", 250, "USD"),
             "misstated": ("ACC-A", "ACC-B", 250, "USD")}
    results = {}
    for event, amount, observed in (("genuine", 250, 250), ("misstated", 400, 250),
                                    ("colluding", 400, 400)):
        terms = ("ACC-A", "ACC-B", amount, "USD")
        common = dict(zip(TERMS, (event, *terms)), version=VERSION)
        sender = {**common, "role": "sender", "source_id": source_ids["sender"],
                  "dependencies": {}, "authorized": True, "balance_before": 1000,
                  "balance_after": 1000 - observed}
        receiver = {**common, "role": "receiver", "source_id": source_ids["receiver"],
                    "dependencies": {}, "balance_before": 100, "balance_after": 100 + observed}
        settlement = {**common, "role": "settlement", "source_id": source_ids["settlement"],
                      "executed": True, "dependencies": {
                          "sender": claim_digest(sender), "receiver": claim_digest(receiver),
                      }}
        originals = [encode_claim(claim, keys[claim["role"]])
                     for claim in (sender, receiver, settlement)]
        controls = {
            "A_replicated": validate_event(event, originals, replicated, check_consequences=False),
            "B_authenticated_agreement": validate_event(event, originals, independent,
                                                        check_consequences=False),
            "C_with_consequences": validate_event(event, originals, independent),
        }
        case = {"matches_ground_truth": truth.get(event) == terms}
        for name, finding in controls.items():
            report = asdict(finding)
            originals_report = report.pop("inputs")
            if details:
                for item in originals_report:
                    item["original_hex"] = item.pop("original").hex()
                report["inputs"] = originals_report
            case[name] = report
        results[event] = case
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--details", action="store_true", help="include original claim bytes as hex")
    args = parser.parse_args()
    print(json.dumps(experiment(args.details), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
