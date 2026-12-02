# IndependentWitness

IndependentWitness is a local research project for independently observing transaction records, verifying later ledger snapshots against those observations, and reconstructing the history the witness captured.

The prototype targets WSL Ubuntu, Python 3.10.12, SQLite through Python's standard library, and local execution with synthetic data only. It requires no external dependencies or APIs.

## Run the observation experiment

Run these commands from the repository root. The experiment uses a fresh directory each time. Capture prints a checkpoint to standard output only after the committed chain has been checked. The separate checkpoint directory simulates reviewer custody. Retain that original checkpoint independently and supply it explicitly at verification.

```bash
mkdir -p runtime
experiment_dir=$(mktemp -d runtime/task002.XXXXXX)
mkdir "$experiment_dir/retained"
python3 independent_witness.py fixtures "$experiment_dir/sources"
python3 independent_witness.py capture "$experiment_dir/sources" "$experiment_dir/witness.sqlite" > "$experiment_dir/retained/checkpoint.json"
python3 independent_witness.py verify "$experiment_dir/witness.sqlite" "$experiment_dir/retained/checkpoint.json"
python3 -m unittest discover -s tests -v
```

Successful verification reports 300 observations. The synthetic source records are deterministic. The checkpoint digest incorporates local capture timestamps and will vary across runs. Capture into a fresh witness file if a previous run committed but its checkpoint was lost.

Discrepancy reporting and historical reconstruction are subsequent work.

Cryptographic evidence does not establish that an original input was truthful. A local simulation does not establish physical independence. Witness sequence establishes ingestion order. Capture timestamps come from the local wall clock and carry no independent time verification.

## Project documentation

- [Architecture](docs/ARCHITECTURE.md) defines the capture, verification, comparison, and reconstruction design and prototype acceptance criteria.
- [Threat model](docs/THREAT_MODEL.md) describes trust boundaries and failure cases.
- [Research journal](docs/RESEARCH_JOURNAL.md) records inspected facts, design assumptions, and open hypotheses.
- [Roadmap](docs/ROADMAP.md) defines the review gate and later research.
- [Working rules](AGENTS.md) governs repository tasks.
