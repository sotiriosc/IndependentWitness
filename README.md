# IndependentWitness

IndependentWitness is a local research project for independently observing transaction records, verifying later ledger snapshots against those observations, and reconstructing the history the witness captured.

Task 001 establishes the documentation foundation. The proposed prototype targets WSL Ubuntu, Python 3.10.12, SQLite through Python's standard library, and local execution with synthetic data only. It requires no paid dependencies or APIs. Prototype implementation awaits human review.

## Proposed prototype

Generate 100 synthetic transactions and replicate them across three simulated SQLite ledgers. A separate witness process captures each ledger's 100 original records into its own SQLite database, retaining the original bytes and source timestamps alongside witness capture timestamps. It links the 300 observations with SHA-256 and records the chain head and entry count in a checkpoint held separately from the database.

After capture, apply controlled changes to the ledgers. Compare each current ledger with its captured baseline to identify modified records, deletions, duplicates, conflicts, and unexpected records. Reconstruct each ledger's captured records from the verified witness data alone.

Cryptographic evidence does not establish that an original input was truthful. A local simulation does not establish physical independence or independently verified time.

## Project documentation

- [Architecture](docs/ARCHITECTURE.md) defines the capture, verification, comparison, and reconstruction design and prototype acceptance criteria.
- [Threat model](docs/THREAT_MODEL.md) describes trust boundaries and failure cases.
- [Research journal](docs/RESEARCH_JOURNAL.md) records inspected facts, design assumptions, and open hypotheses.
- [Roadmap](docs/ROADMAP.md) defines the review gate and later research.
- [Working rules](AGENTS.md) governs repository tasks.
