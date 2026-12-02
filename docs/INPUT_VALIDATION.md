# Input provenance and causal validation

Task 009 compares replicated data, authenticated agreement, and checks on independently reported transfer consequences. It uses only synthetic financial data and operates separately from the existing ledgers, witness, temporal authority, and closure archive.

## Evidence protocol

Each input is a UTF-8 JSON envelope containing a `claim` object and a lowercase hexadecimal HMAC-SHA256 `tag`. All claims bind `version`, `event_id`, `source_id`, `role`, `sender`, `receiver`, `amount_cents`, `currency`, and `dependencies`. Claim version is 1. Amounts are positive integer cents. The currency is a single three-letter code agreed by all parties. The model assumes transfers between distinct accounts and excludes fees, overdrafts, and currency conversion.

| Role | Required additional fields | Dependencies |
| --- | --- | --- |
| Sender | Authorization boolean and sender's before and after balances | Empty object |
| Receiver | Receiver's before and after balances | Empty object |
| Settlement | Execution boolean | Sender and receiver claim digests, keyed by role |

HMAC authenticates every claim field using the prefix `IndependentWitness/input-validation/v1/claim-auth`, a NUL byte, and canonical JSON. Dependency identifiers hash the canonical claim with SHA-256 under the separate `claim-digest` purpose. Both use sorted keys, ASCII escaping, UTF-8, and compact separators. Transport formatting sits outside the canonical claim. The validator retains the exact original envelope bytes, including whitespace, malformed inputs, and repeated copies, alongside the findings. The CLI exposes those bytes as hex with `--details`. The experiment keeps the report in memory or emits it on stdout for caller retention.

The verifier's trusted registry maps each source to an authorized role, its own synthetic key, and a declared provenance domain. Submitters cannot register themselves or override that metadata in a claim. Three sources can have different IDs and keys and still depend on one upstream source. The validator counts the custodian's configured provenance domains, and the soundness of that classification is a trust assumption. Each holder of a symmetric key can generate claims for that source. The registry custodian can configure trusted identities and can access their keys.

## Decision rules

1. Mark structural validity, authentication, role authorization, and binding to the requested event for each input. A signed claim from another event remains authenticated and is rejected for the requested event.
2. Deduplicate admitted claims by their canonical, authenticated content. Retain all originals and any conflicting authenticated variants. Agreement requires matching event ID, sender, receiver, currency, and amount. This model requires one admissible claim for each of the three roles.
3. Require distinct configured provenance domains for corroboration. Check declared authorization and execution, debit and credit against the agreed amount, conservation, nonnegative balances, and settlement references against the actual admitted sender and receiver claim digests. An evidence reference establishes which content a settlement claim names. The reference and the reported balance snapshots supply no independently verified ordering or physical time.
4. Report `corroborated_under_configured_assumptions`, `conflicting`, `insufficient`, or `invalid_or_unauthenticated`. Authenticated contradictions take priority over invalid additions. An invalid addition prevents corroboration of an otherwise consistent bundle. Missing evidence or a shared provenance domain independently limits corroboration. A classification applies to the bundle presented for a single event.

## Reproduce and compare

```bash
python3 input_validation.py
python3 input_validation.py --details
python3 -m unittest discover -s tests -p test_input_validation.py -v
python3 -m unittest discover -s tests -v
```

Use Linux with local Unix socket binding permitted for the full existing regression suite. The demo uses a separately authored synthetic journal to score each claim bundle after validation. It supplies the validator only with the event selector, claims, source registry, and check mode. The same claim inputs are used across controls to isolate the effect of changing the trusted provenance configuration and enabling consequence checks.

| Synthetic case | Ground truth | A · One upstream domain | B · Authenticated agreement in distinct domains | C · Agreement plus consequence checks |
| --- | --- | --- | --- | --- |
| Genuine | A 250-cent transfer occurred and was claimed correctly | Insufficient | Corroborated | Corroborated |
| Misstated | A 250-cent transfer was reported as 400 cents, with debit and credit still showing 250 | Insufficient | Corroborated | Conflicting. Both changes differed from the claimed amount. |
| Colluding | No transfer occurred. The sources agreed on a fabricated 400-cent transfer and balances. | Insufficient | Corroborated | Corroborated |

All 105 tests passed on Python 3.10.12 with SQLite 3.37.2, including the 83 prior tests and 22 focused tests. The negative controls temporarily bypassed authentication or removed consequence findings and confirmed that the ordinary wrong-key or incorrect-debit assertions failed under those faults. The restored checks passed. The standalone CLI reproduced the table.

## Limits and possible later integration

Authentication identifies the key that authorized a claim. Dependencies identify referenced evidence, and balance checks detect arithmetic inconsistencies within the supplied event. The collusion result shows that even exact agreement, conservation, and valid dependencies can describe a non-event. Actual source independence, the truth of balances and authorization, cross-event ledger continuity, and physical order remain outside the experiment. Identical evidence can be presented again for the same event. Rejecting a replay into a different event does not provide a global replay log.

A later integration could preserve a versioned evidence bundle with the exact received bytes, validator findings, and the identity or version of the registry configuration. A separate commitment to that bundle could then be received against a future temporal reference state. The current version 1 witness checkpoint and receipt commit to the existing ledger observations. They do not authenticate this module's provenance fields, validation findings, or evidence bundles.
