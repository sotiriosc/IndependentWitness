# Durable evidence and decision replay

Task 011 preserves the evidence and decisions of the synthetic transfer experiment in a separate SQLite database. The observer records what was submitted. The validator checks the evidence under configured rules. The local state transition records what this experiment accepted. An auditor can reproduce that decision from the preserved evidence and independently supplied configuration. These roles establish no external transfer execution.

## Policy and record format

The public policy commits to the trusted source IDs, roles, provenance domains, initial accounts and balances, account authorization and settlement policy, initial state commitment, and the versions of the decision, input, and state protocols. Supply the original initializer, registry configuration, and historical HMAC keys separately when replaying. SQLite stores the public policy and an aggregate confirmation derived from domain-separated HMACs over the policy digest and source identities. That confirmation detects a wrong historical key even if the corresponding source was unused. Keep high-entropy keys outside the history and reports. The confirmation can serve as a guessing check against weak keys. This experiment uses one policy and key set per history.

The commitments use SHA-256 over `IndependentWitness/decision-history/v1/`, a purpose name, a NUL byte, and canonical JSON. The `policy` digest covers public configuration. The `keys` digest covers the source-key confirmation tags. The `genesis` digest commits to both, and the `decision` digest covers one record. Every decision links to its predecessor. A retained decision reference consists of the latest submission sequence and digest.

The record stores the requested event, original inputs as ordered lowercase hex, input validation findings alongside them, decision and reason, prior and resulting accepted state references, resulting balances, and the evidence commitment for an accepted transfer. Original byte order, formatting, invalid bytes, and duplicates survive intact. Rejected claims and replay attempts stay in submission history while leaving accepted state unchanged.

Each completed submission appends one SQLite row. For an accepted transfer, that row contains its evidence and decision as well as the accepted transition fields and balances. The append commits all of them together under a SQLite immediate transaction. Submission sequence includes rejected decisions, and accepted state sequence advances only on acceptance. A fault before commit leaves neither a decision nor a state transition. API precondition errors, a failed reference check, or infrastructure failures are outside completed submission history.

## Structural verification and semantic replay

| Check | What it does |
| --- | --- |
| Structural verification | Recomputes hashes, checks predecessor links and sequence continuity, and validates accepted state links against the stored records. A separately retained latest reference pins the exact history. This check uses no historical key material and does not re-evaluate stored findings. |
| Semantic replay | First verifies one retained SQLite snapshot. It checks the independently supplied policy and keys, starts from the trusted initialization, and recomputes each decision and resulting state from the original bytes. It compares the recomputed record to the stored one before advancing replay state. |

Replay reconstructs the accepted state and ordered audit records in memory. The original source and operational databases can be unavailable. It still requires the preserved evidence history, authentic reference, original rules and configuration, and historical keys. Preserve those independently of the operational databases. The demo retains the reference outside SQLite in the running experiment. It models neither a separate custodian nor external reference delivery.

## Reproduce

```bash
python3 decision_history.py
python3 -m unittest discover -s tests -p test_decision_history.py -v
python3 -m unittest discover -s tests -p test_decision_history.py -k negative_control -v
python3 -m unittest discover -s tests -v
```

The full suite requires local Unix socket binding for the existing archive tests. The CLI deletes disposable source and operational databases before replay. It reproduced four decisions in order: accepted, rejected, exact replay, accepted. Both malformed inputs were recovered exactly as `ff`. The two accepted transitions left Alice at 700 cents and Bob at 400 cents. The last accepted event was absent from the independently specified synthetic external journal.

All 138 tests passed, including the 122 prior tests and 16 new tests. The adversarial tests covered atomic interruption, concurrent submissions, malformed and conflicting inputs, alteration of evidence bytes, findings and resulting balances, missing submissions, rollback, and wrong policy or keys. A fully rehashed alternate history failed against the original reference. With a counterfeit reference, rehashed findings and rehashed balances could pass structural checks. Semantic replay rejected both. The negative control replaced semantic replay with structural verification and triggered the ordinary rejection assertion.

## Limits

An older intact prefix still replays successfully without the latest reference. Retain the authentic latest reference outside the history's rollback domain. The preserved chain and reproduced decisions establish local processing under the supplied assumptions. Consistent false evidence can survive both. Source-key custody, initialization, policy integrity, reference custody, and external occurrence remain distinct trust questions. Physical time remains unresolved.

This history has its own format and commitment. The original witness checkpoints and version 1 closure archive cover the original witness format. A separate typed protocol can anchor newly initialized identified histories. [Temporal anchoring of decision history](DECISION_ANCHOR.md)
