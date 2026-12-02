# IndependentWitness

IndependentWitness is a local research project for independently observing transaction records, verifying later ledger snapshots against those observations, and reconstructing the history the witness captured.

The prototype targets WSL Ubuntu, Python 3.10.12, SQLite through Python's standard library, and local execution with synthetic data only. It requires no external dependencies or APIs.

## Run the discrepancy and reconstruction experiment

Run these commands from the repository root. The experiment uses a fresh directory each time. Capture prints a checkpoint to standard output only after the committed chain has been checked. The separate checkpoint directory simulates reviewer custody. Retain that original checkpoint independently and supply it explicitly at verification.

```bash
mkdir -p runtime
experiment_dir=$(mktemp -d runtime/task004.XXXXXX)
mkdir "$experiment_dir/retained"
python3 independent_witness.py fixtures "$experiment_dir/sources"
python3 independent_witness.py capture "$experiment_dir/sources" "$experiment_dir/witness.sqlite" > "$experiment_dir/retained/checkpoint.json"
python3 independent_witness.py verify "$experiment_dir/witness.sqlite" "$experiment_dir/retained/checkpoint.json"
python3 independent_witness.py compare "$experiment_dir/sources" "$experiment_dir/witness.sqlite" "$experiment_dir/retained/checkpoint.json"
python3 independent_witness.py mutate "$experiment_dir/sources"
python3 independent_witness.py compare "$experiment_dir/sources" "$experiment_dir/witness.sqlite" "$experiment_dir/retained/checkpoint.json"
rm -- "$experiment_dir/sources/A.sqlite" "$experiment_dir/sources/B.sqlite" "$experiment_dir/sources/C.sqlite"
rmdir -- "$experiment_dir/sources"
python3 independent_witness.py reconstruct "$experiment_dir/witness.sqlite" "$experiment_dir/retained/checkpoint.json" "$experiment_dir/recovered"
python3 independent_witness.py compare "$experiment_dir/recovered" "$experiment_dir/witness.sqlite" "$experiment_dir/retained/checkpoint.json"
python3 -m unittest discover -s tests -v
```

Successful verification reports 300 observations. The synthetic source records are deterministic. The checkpoint digest incorporates local capture timestamps and will vary across runs. Capture into a fresh witness file if a previous run committed but its checkpoint was lost.

The first comparison reports zero findings. The one-time mutation command requires the original synthetic fixture, and the second comparison reports the six controlled discrepancies. Comparison emits JSON with per-ledger status and findings based on exact record bytes. An incomplete ledger has errors and no deletion findings. A witness or checkpoint verification failure returns a nonzero exit status and no JSON report.

Reconstruction creates three new SQLite ledgers and a separate `manifest.json`. The manifest contains the retained checkpoint values and per-ledger record metadata in witness order, including the SHA-256 digest of every recovered record. Supply a new output directory under an existing parent. Publication uses an atomic no-replace rename on Linux. The final comparison reports zero discrepancies across the 300 recovered records.

Recovery is limited to observed record content and witness order. Recovered SQLite files have newly assigned row IDs, and the witness has no record of transactions it did not observe.

Cryptographic evidence does not establish that an original input was truthful. A local simulation does not establish physical independence. Witness sequence establishes ingestion order. Capture timestamps record witness processing time from the local wall clock after reading each ledger snapshot. Those timestamps carry no independent time verification.

## Project documentation

- [Architecture](docs/ARCHITECTURE.md) defines the capture, verification, comparison, and reconstruction design and prototype acceptance criteria.
- [Threat model](docs/THREAT_MODEL.md) describes trust boundaries and failure cases.
- [Research journal](docs/RESEARCH_JOURNAL.md) records inspected facts, design assumptions, and open hypotheses.
- [Roadmap](docs/ROADMAP.md) defines the review gate and later research.
- [Working rules](AGENTS.md) governs repository tasks.
