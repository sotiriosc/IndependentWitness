# Roadmap

## Task 001 · Documentation foundation

Completed and approved. Defined project scope, architecture, trust boundaries, and research questions.

## Task 002 · Observation, preservation, and verification

Implemented and approved after independent source review. The CLI generates the three synthetic ledgers, atomically captures 300 observations, and checks integrity against a separately retained checkpoint. All 21 unit tests passed, and a separate CLI run verified 300 observations. Source snapshots use one read-only connection per ledger. Checkpoint handoff is manual, and capture timestamps rely on the local clock. [Research journal](RESEARCH_JOURNAL.md#2026-12-02--task-002)

## Task 003 · Historical discrepancy detection

Implemented and approved after independent source review. The CLI compares current read-only snapshots with the immutable observations returned by verification. All 31 tests passed. A separate CLI run produced zero findings before mutation and six after mutation. Incomplete ledgers suppress deletion findings. [Research journal](RESEARCH_JOURNAL.md#2026-12-02--task-003)

## Task 004 · Historical reconstruction

Implemented and approved after review. All 41 tests passed. A separate CLI experiment found six discrepancies before source deletion, recovered 300 records from the verified witness, and found zero discrepancies in the recovered ledgers. The manifest preserves witness metadata, and recovery is limited to observed record content and witness order. [Research journal](RESEARCH_JOURNAL.md#2026-12-02--task-004)

## Task 005 · Random temporal reference field

Implemented and approved after independent source review. All 54 tests passed. The CLI compared timestamp claims, copied grids, and authenticated receipts using one authority and the existing witness checkpoint. The original historical receipt remained verifiable. The authority rejected new submissions for its closed tick, while tests demonstrated rollback and key-compromise failures. [Temporal reference experiment](TEMPORAL_REFERENCE.md)

## Task 006 · Independent state closure and rollback detection

Implemented and approved after independent source review. All 69 tests passed. An independently pinned archive preserved finalized receipt sets after authority rollback and key compromise. Interrupted progression blocked later writes. Active-state rollback, compromised archive custody, and false commitments accepted before closure remain demonstrated limits. [Independent state closure](STATE_ANCHOR.md)

## Task 007 · Independent archive custody

Implemented and approved after independent source review. All 83 tests passed. The existing coordinator can use the archive through a bounded Unix socket with kernel UID enforcement and independently retained references. Tests used separate processes under one account. [Archive custody and deployment](ARCHIVE_CUSTODY.md)

## Task 008 · Verify independent custody boundaries

Independently validated and approved. The reviewers exercised three Linux UIDs, observed 31 permission denials, and detected deliberately weakened permissions and append authorization. The local Task 008 run exercised one UID. The custodian confirms and distributes the latest authentic reference for independent retention. [Research journal](RESEARCH_JOURNAL.md#task-008--independent-validation-reported-by-the-project-owner)

## Task 009 · Input provenance and causal validation

Implemented and approved after independent source review. All 105 tests passed. The independent-domain agreement control accepted a misstated amount that the consequence checks exposed. Fully colluding sources still produced a corroborated false event. Evidence validation runs separately from the existing witness and receipt formats. [Input validation experiment](INPUT_VALIDATION.md)

## Task 010 · Historical state continuity

Implemented and approved after independent source review. All 122 tests passed locally. Retained account state and policy blocked obsolete and fabricated prior balances, unauthorized account use, duplicate event identities, and competing expenditures. A consistent false external event still gained local acceptance. The rollback experiment distinguished checking an independently retained head from checking local history alone. [State continuity experiment](STATE_VALIDATION.md)

## Task 011 · Durable evidence and decision replay

Implemented and approved after independent source review. All 138 tests passed locally. A separate history stores original evidence, policy provenance, decisions, and accepted state links. A CLI run independently reproduced decisions after removing the source and operational databases. Semantic replay detected altered results that passed structural checks under a counterfeit reference. [Durable evidence and replay](DECISION_HISTORY.md)

## Task 012 · Temporal anchoring of decision history

Implemented and approved after independent source review. All 156 tests passed locally. A separate typed receipt and closure bind an identified decision history to a reference state. Finalized receipt membership, structural integrity, semantic replay, and external truth are reported separately. The CLI reconstructed accepted balances after removal of disposable operational stores. Separate-account deployment of the typed protocol remains pending. [Temporal anchoring experiment](DECISION_ANCHOR.md)

## Task 013 · Comprehensive adversarial audit

Audit complete and awaiting human review. All 156 baseline tests passed. The audit reproduced replay diagnostic drift and demonstrated that shared validation and replay can reproduce a deliberately wrong rule. Priorities are stable replay diagnostics, separate typed custody, independently retained current references, and rule conformance tests backed by an independent oracle. [Findings and reproduction](ADVERSARIAL_AUDIT.md)

## Subsequent research

Each topic requires a separately approved task with explicit trust assumptions and measurable acceptance criteria.

| Topic | Initial investigation |
| --- | --- |
| Independent time verification | Evaluate evidence for earliest and latest observation times and document uncertainty and reliance on time providers. |
| Unpredictable time-bound states | Build on Task 005 by modeling when a freshness challenge becomes knowable, how long it is valid, and what independently retained state can reveal rollback. |
| Causal relationships | Build on Tasks 009 and 010 by testing which partial order can be reconstructed from independently observed records. |
| Multiple witnesses | Compare diverging and overlapping observations, checkpoint exchange, and shared failure domains. |
| Hardware isolation and administrative tamper resistance | Model privileged actions against source, witness, clock, and checkpoint storage, then evaluate what separately administered or isolated hardware changes. |
