# Independent state closure

Task 006 tests whether a separately retained record of all receipts issued during a tick protects finalized evidence after authority rollback or later loss of the HMAC key. The existing witness checkpoint and version 1 receipts carry through unchanged. The archive is a separate SQLite database that simulates an independently administered store on the same host.

## Archive and coordination

Each closure records the authority session, tick, grid fingerprint, original local state timestamp, complete receipts sorted by checkpoint commitment, receipt count, and previous closure digest. The current digest is SHA-256 over the ASCII prefix `IndependentWitness/state-anchor/closure/v1`, followed by a NUL byte and canonical JSON. The digest is stored separately from the hashed payload. The genesis head uses tick zero and a digest of 64 zero characters. The archive validates canonical encoding, receipt identity and uniqueness, digest links, contiguous ticks, and session identity. Its supported write interface only appends, with an explicit expected head checked inside the archive write transaction.

One authorized coordinator routes authority submissions, closure, and progression. The archive custodian accepts append requests only from that coordinator. The coordinator takes the authority's SQLite write lock, checks the archive against the independently supplied head, and compares the finalized authority history against the archive. It checks the authenticated state metadata and exact issuance log at every finalized tick, and requires one active tick immediately beyond the archived prefix.

To advance, the coordinator authenticates the active issuance log while holding the authority lock, commits its complete closure to the archive, then closes and advances the authority within the authority transaction. The lock serializes coordinator operations on the authority database. Using the original Task 005 write interface, direct database writes, or a second authorized writer outside this workflow bypasses coordination. Task 005 stays available for the control experiments.

## Verification and independent custody

| Evidence | Verification |
| --- | --- |
| Receipt authentication | The original authority checks the HMAC, commitment, and reference state. Key holders can generate matching tags. |
| Provisional active-state evidence | The coordinator also checks that the receipt is in the current issuance log for the active tick and that the authority and archive agree at the independently supplied head. |
| Finalized historical evidence | The verifier checks the archive prefix against an independently obtained reference and requires the exact receipt, including its tag, in that tick's archived set. The authority database and key can be unavailable. |

An archive reference contains a session ID, tick, and digest. Obtain it from the trusted archive custodian or a previously retained copy independent of the claimant. A historical pin authenticates its prefix. Use the latest independently held pin to detect rollback that removes a newer suffix. A digest supplied by a claimant alongside a rewritten archive can authenticate that claimant's alternate history and provides no independent assurance. Retain references separately from both databases and keep the original witness checkpoint for separate verification of the observed records.

## Interruption and recovery

The archive and authority commits use separate SQLite transactions. If the process stops after the archive commit and before the authority commit, the closure may already be finalized while the authority still shows its tick as active. Further coordinator submissions and progression fail closed after restart. Historical verification can proceed against the committed closure once the custodian has independently confirmed and retained its reference.

Recovery requires an operator to confirm the authentic archive prefix and preserve it. Resume the same session only after restoring consistent authority state from a trusted copy containing the exact archived history and the next active tick. If a matching copy is unavailable, retain the archive for historical verification and start a new session with fresh databases under explicit operator authorization. The experiment provides no automatic repair procedure. Rolling back the archive or reopening a finalized tick discards the independent protection.

## Reproduce

Run from the repository root. The CLI creates a fresh authority and archive and prints the closure and reference. The adversarial test module runs each manipulation against disposable SQLite files.

```bash
set -eu
experiment_dir=$(mktemp -d)
key_dir=$(mktemp -d /tmp/iw-anchor-key.XXXXXX)
(umask 077; python3 -c 'import secrets, sys; sys.stdout.buffer.write(secrets.token_bytes(32))' > "$key_dir/authority.key")
python3 independent_witness.py fixtures "$experiment_dir/sources"
python3 independent_witness.py capture "$experiment_dir/sources" "$experiment_dir/witness.sqlite" > "$experiment_dir/checkpoint.json"
python3 independent_witness.py verify "$experiment_dir/witness.sqlite" "$experiment_dir/checkpoint.json"
python3 state_anchor.py "$experiment_dir/checkpoint.json" "$experiment_dir/authority.sqlite" "$experiment_dir/archive.sqlite" "$key_dir/authority.key"
python3 -m unittest discover -s tests -p test_state_anchor.py -v
python3 -m unittest discover -s tests -v
```

## Observed results

The full suite passed all 69 tests on Python 3.10.12 with SQLite 3.37.2, including all 54 prior tests. A separate CLI run used a checkpoint verified against 300 observations. The receipt was provisional before closure and verified as finalized afterward. Tests covered deterministic hashing, complete ordered receipt sets, empty ticks, and consecutive closures.

| Experiment | Observed result |
| --- | --- |
| Restore the authority database from before closure, delete a newer state, or restore an authenticated old active row | The intact archive exposed the progression mismatch and the coordinator blocked the attempted submission or advance. |
| Submit to a finalized tick or append a conflicting closure | Rejected. A simulated concurrent submission using the previous head also failed. |
| Forge an old receipt with the key and replace the authority's historical issuance log | HMAC authentication passed. The archived set stayed intact, excluded the forged receipt, and still verified the original. The divergent log blocked coordinator writes. |
| Lose the authority database and key | The original finalized receipt still verified against the archive and authentic reference. |
| Interrupt after committing the archive and before advancing the authority | The receipt remained finalized. New submissions and progression failed after restart. |
| Roll back or rewrite the archive | The authentic newer reference detected rollback and rejected a rewritten closure. With both databases rolled back and only the stale genesis reference in use, the experiment produced a competing finalized closure. Trusting the rewritten reference also allowed the altered history to verify. |
| Roll back the active tick before finalization or accept a false commitment before closure | Active-state rollback erased a provisional receipt. A structurally valid false commitment accepted before closure gained finalized membership. |

Finalization establishes the archived set under the trusted head. It leaves transaction truth and physical time unresolved. The same-host experiment gives no assurance against an administrator who controls the authority, archive, and independent references.
