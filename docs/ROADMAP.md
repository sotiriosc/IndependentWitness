# Roadmap

## Task 001 · Documentation foundation

Define the project scope, local environment, architecture, trust boundaries, and research questions. Review fixture choices and acceptance criteria with the project owner before authorizing implementation.

## Proposed next task · Local prototype

Once approved, implement the synthetic fixture, three source ledgers, witness capture and checkpoint verification, discrepancy reporting, and reconstruction using Python 3.10.12 and SQLite. Exercise the clean baseline, the controlled mutations, witness integrity failures, and source-independent recovery. Record commands, observed results, and limitations in the research journal. The [architecture acceptance criteria](ARCHITECTURE.md#prototype-acceptance-criteria) define completion.

## Subsequent research

Each topic requires a separately approved task with explicit trust assumptions and measurable acceptance criteria.

| Topic | Initial investigation |
| --- | --- |
| Independent time verification | Evaluate evidence for earliest and latest observation times and document uncertainty and reliance on time providers. |
| Unpredictable time-bound states | Model when a freshness challenge becomes knowable, how long it is valid, and how a verifier detects replay. |
| Causal relationships | Represent explicit event dependencies and test which partial order can be reconstructed from observed records. |
| Multiple witnesses | Compare diverging and overlapping observations, checkpoint exchange, and shared failure domains. |
| Hardware isolation and administrative tamper resistance | Model privileged actions against source, witness, clock, and checkpoint storage, then evaluate what separately administered or isolated hardware changes. |
