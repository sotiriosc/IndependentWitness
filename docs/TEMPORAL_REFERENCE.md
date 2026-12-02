# Random temporal reference field

## Hypothesis

The original hypothesis was that a changing 8×8 field of random RGB colors could give evidence a temporal reference. A grid is unpredictable before generation, but a party can copy it after disclosure. Even a much larger grid can be copied alongside a different historical claim. This experiment tests whether the authority can prevent retrospective submission by authenticating the exact checkpoint against its own active state and enforcing closure.

One field is appropriate for the current architecture. The witness already commits to observations from all three source ledgers in a single version 1 checkpoint. One reference authority can receive that commitment and test the binding independently of ledger identity. The authority uses a separate SQLite database on the same host.

## Protocol

- A new database starts at tick 1 with a random session identity. Each explicit advance closes the active state and creates the next tick in one SQLite transaction. Generate the grid from 192 bytes of `secrets.token_bytes` in row-major RGB order. Store those bytes, their SHA-256 fingerprint, and the local timestamp assigned at generation. The grid is generated independently of the clock. Future ticks have no stored or exposed grid.
- A submitter provides an existing version 1 checkpoint. For automatic selection, omit the tick. An optional tick acts as an assertion about the current state. The authority selects and authenticates the active state and rejects a different tick. State advancement and receipt insertion use SQLite immediate transactions. A unique key prevents submitting the same commitment twice within a tick.
- Encode payloads with the witness's canonical JSON serializer. Prefix the result with the ASCII string `IndependentWitness/temporal-reference/v1/`, the purpose, and a NUL byte. The `checkpoint` purpose hashes the serialized version 1 checkpoint with SHA-256. The `receipt` purpose authenticates protocol version, session identity, tick, grid fingerprint, and checkpoint commitment with HMAC-SHA256. The witness schema and the original version 1 observation hash remain intact.
- Separately authenticate state metadata with the `state` purpose. The metadata includes session, tick, timestamp, grid fingerprint, and active or closed status. Recompute the grid fingerprint from the stored bytes. A `session` key check rejects reopening with the wrong key. Authentication tags use constant-time comparison. Keep the random key in an external file. The database stores tags and the session key check.
- `state(tick)` looks up historical states. `issued_receipt(tick, checkpoint)` reads the issuance log. `authenticate(receipt, checkpoint)` checks the submitted receipt's tag, the exact supplied checkpoint, and the matching stored state without creating an entry or requiring it in the issuance log. A receipt authenticated by the original authority remains valid after its tick closes. Altered stored state raises an authentication error.

## Reproduce

Run from the repository root in Bash. Use a fresh authority database and an external 32-byte key file.

```bash
set -eu
experiment_dir=$(mktemp -d)
key_dir=$(mktemp -d /tmp/iw-authority-key.XXXXXX)
(umask 077; python3 -c 'import secrets, sys; sys.stdout.buffer.write(secrets.token_bytes(32))' > "$key_dir/authority.key")
python3 independent_witness.py fixtures "$experiment_dir/sources"
python3 independent_witness.py capture "$experiment_dir/sources" "$experiment_dir/witness.sqlite" > "$experiment_dir/checkpoint.json"
python3 independent_witness.py verify "$experiment_dir/witness.sqlite" "$experiment_dir/checkpoint.json"
python3 temporal_reference.py "$experiment_dir/checkpoint.json" "$experiment_dir/reference.sqlite" "$key_dir/authority.key"
python3 -m unittest discover -s tests -v
```

## Observed results

The CLI used a checkpoint independently verified against all 300 synthetic witness observations. The alternate commitment changed one digit of the checkpoint's final digest while retaining its shape. It represented a different evidence claim for the control.

| Control | Result |
| --- | --- |
| A · Self-reported timestamp | The alternate claim passed with the same historical timestamp. The check did not bind the timestamp to the commitment. |
| B · Grid and timestamp lookup | The alternate claim passed with the copied tick 1 grid and timestamp. Exact grid matching still left the commitment unchecked. |
| C · Authenticated checkpoint receipt | The original tick 1 receipt remained valid after advancement. It failed for the alternate checkpoint, and the authority rejected submitting the alternate for closed tick 1. The alternate received a new receipt at active tick 2. |

All 54 tests passed on Python 3.10.12 with SQLite 3.37.2, including the 41 previous tests. Tests exercised persisted state and receipts, serialized advancement and submission, restart, duplicate rejection, tag and state changes, copying old grids, rollback, and key compromise.

## Limits demonstrated

- **Database rollback.** Restoring an authentic database snapshot from before tick 1 closed made tick 1 active again. The restored authority issued a valid tick 1 receipt for a different commitment. State authentication detects unauthorized edits, while an older authentic snapshot can still pass. Rollback resistance requires independently retained state or external commitments.
- **Key compromise.** A party holding the HMAC key computed a valid tag for a different commitment at a closed tick. Historical authentication passed. The issuance log had no record of the receipt. An attacker controlling both the key and database could also change the log and generate matching state tags. Verifiers with the shared key have the same signing capability.
- **Time and evidence.** Logical ticks order states within an intact session. Local timestamps are informational. A receipt authenticates the authority's claim that it received a specific commitment in a state. It cannot establish the truth, creation time, or UTC age of underlying transactions. A receipt can also be issued for a structurally valid checkpoint whose witness data the authority has never examined. Witness verification is a separate step. Hosting both processes on one machine leaves them in a shared administrative trust domain.
