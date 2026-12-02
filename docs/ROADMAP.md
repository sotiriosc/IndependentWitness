# Roadmap

## Task 001 · Documentation foundation

Completed and approved. Defined project scope, architecture, trust boundaries, and research questions.

## Task 002 · Observation, preservation, and verification

Implemented and approved after independent source review. The CLI generates the three synthetic ledgers, atomically captures 300 observations, and checks integrity against a separately retained checkpoint. All 21 unit tests passed, and a separate CLI run verified 300 observations. Source snapshots use one read-only connection per ledger. Checkpoint handoff is manual, and capture timestamps rely on the local clock. [Research journal](RESEARCH_JOURNAL.md#2026-12-02--task-002)

## Task 003 · Historical discrepancy detection

Implemented and awaiting human review. The CLI compares current read-only snapshots with the immutable observations returned by verification. All 31 tests passed. A separate CLI run produced zero findings before mutation and six after mutation. Incomplete ledgers suppress deletion findings. [Research journal](RESEARCH_JOURNAL.md#2026-12-02--task-003)

## Proposed Task 004 · Historical reconstruction

Once approved, reconstruct observed records using verified witness observations and exercise recovery with the source files unavailable. [Architecture acceptance criteria](ARCHITECTURE.md#prototype-acceptance-criteria)

## Subsequent research

Each topic requires a separately approved task with explicit trust assumptions and measurable acceptance criteria.

| Topic | Initial investigation |
| --- | --- |
| Independent time verification | Evaluate evidence for earliest and latest observation times and document uncertainty and reliance on time providers. |
| Unpredictable time-bound states | Model when a freshness challenge becomes knowable, how long it is valid, and how a verifier detects replay. |
| Causal relationships | Represent explicit event dependencies and test which partial order can be reconstructed from observed records. |
| Multiple witnesses | Compare diverging and overlapping observations, checkpoint exchange, and shared failure domains. |
| Hardware isolation and administrative tamper resistance | Model privileged actions against source, witness, clock, and checkpoint storage, then evaluate what separately administered or isolated hardware changes. |
