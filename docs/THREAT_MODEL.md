# Threat model

The witness is designed to retain what it actually observed, detect differences in later source snapshots, and verify the integrity of a captured prefix against a checkpoint retained outside the witness database. A finding establishes a difference relative to the captured baseline. Its cause requires separate evidence.

## Trust boundaries

| Boundary | Prototype assumption | Consequence |
| --- | --- | --- |
| Source records into the witness | The fixture driver produces clean baseline records. The witness records exactly what the source reader returns at capture. | A source can lie about values, omit records, or supply a fabricated timestamp before capture. The witness can preserve that claim faithfully. |
| Source writers and witness storage | Sources and witness use separate processes and files on the same host. Witness reads use SQLite read-only connections. | Separation makes responsibilities explicit, while a shared OS user or administrator can still access both stores. Local simulation does not establish physical independence. |
| Witness database and retained checkpoint | The verifier supplies the authentic checkpoint from a separately held copy. The witness and reviewer are trusted through checkpoint handoff. | Recomputing hashes after editing the witness database leaves a mismatch against the authentic checkpoint. Control of both the database and the checkpoint can defeat this check. |
| Witness clock and sequence | Capture timestamps come from the local wall clock. Sequence numbers record witness ingestion order. | Wall-clock timestamps may be wrong or manipulated. Sequence order does not establish source event order, elapsed time, or causality. |
| Reader snapshots and ledger activity | Each ledger is read in its own SQLite snapshot. Fixture writes stop during baseline capture and discrepancy injection finishes before comparison. | The design makes no claim of a simultaneous snapshot across three independently active ledgers. Changes that occur and disappear between reads can escape detection. |

## Failure and tampering cases

- Post-capture record edits, deletions, duplicates, conflicting versions, and additions are detectable when they appear in the comparison snapshot. The baseline for a ledger comes from that ledger's observations, so agreement among sources never substitutes for a missing observation.
- A hash chain detects changes against an authentic retained checkpoint, including reordered observations, chain truncation, and a fully recomputed chain with a different head. A hash alone provides no source identity, signature, trusted timestamp, or availability guarantee.
- A compromised witness at capture can omit or fabricate observations before computing the checkpoint. Cryptographic evidence does not establish that an original input was truthful.
- Loss or corruption of the witness database can prevent reconstruction. A checkpoint identifies the expected chain and preserves no record contents. An absent or untrusted checkpoint prevents verification under the prototype's trust model.
- Access controls, resistance to a privileged host administrator, and physical and time-source independence remain research questions.
