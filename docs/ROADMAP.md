# Roadmap

## Task 001 · Documentation foundation

Completed and approved. Defined project scope, architecture, trust boundaries, and research questions.

## Task 002 · Observation, preservation, and verification

Implemented and awaiting human review. The CLI generates the three synthetic ledgers, atomically captures 300 observations, and checks integrity against a separately retained checkpoint. All 21 unit tests passed, and a separate CLI run verified 300 observations. Source snapshots use one read-only connection per ledger. Checkpoint handoff is manual, and capture timestamps rely on the local clock. [Research journal](RESEARCH_JOURNAL.md#2026-12-02--task-002)

## Proposed next task · Discrepancy reporting and reconstruction

Once approved, compare current ledger snapshots to the verified baseline and reconstruct observed records using the witness database alone. Exercise the controlled mutations and recovery with the source files unavailable. [Architecture acceptance criteria](ARCHITECTURE.md#prototype-acceptance-criteria)

## Subsequent research

Each topic requires a separately approved task with explicit trust assumptions and measurable acceptance criteria.

| Topic | Initial investigation |
| --- | --- |
| Independent time verification | Evaluate evidence for earliest and latest observation times and document uncertainty and reliance on time providers. |
| Unpredictable time-bound states | Model when a freshness challenge becomes knowable, how long it is valid, and how a verifier detects replay. |
| Causal relationships | Represent explicit event dependencies and test which partial order can be reconstructed from observed records. |
| Multiple witnesses | Compare diverging and overlapping observations, checkpoint exchange, and shared failure domains. |
| Hardware isolation and administrative tamper resistance | Model privileged actions against source, witness, clock, and checkpoint storage, then evaluate what separately administered or isolated hardware changes. |
