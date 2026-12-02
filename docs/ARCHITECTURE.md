# Architecture

## Prototype scope

The first prototype runs locally on WSL Ubuntu with Python 3.10.12 and SQLite using the Python standard library. A fixture driver generates 100 transactions with stable IDs `TX-001` through `TX-100`. Ledgers A, B, and C each receive the same original fixture in a separate SQLite file. A separate witness process reads each source through a read-only SQLite connection and writes a fourth database. The fixture driver and source writers operate on the three source databases. The witness owns its database. Keep generated state under `runtime/`.

Each source record is stored as a UTF-8 JSON byte sequence with exactly three fields. `transaction_id` is a nonempty string, `source_timestamp` is an ISO-format string with a UTC offset, and `amount_cents` is a positive integer. A source row has its own storage identity so several rows can claim the same transaction ID. Preserve the full source bytes, including JSON formatting. Compare raw bytes to detect changes, and parse valid records to group them by transaction ID. Fail baseline capture if any source record is malformed, a transaction ID is missing or repeated, or a ledger lacks the expected set of fixture IDs.

## Capture and integrity

1. Finish writing the baseline fixture before capture begins and delay discrepancy injection until the checkpoint is held. Read one SQLite snapshot per ledger in A, B, C order, then process its records in transaction-ID order. The transaction sequence assigned by the witness establishes ingestion order.
2. For each row, preserve the ledger ID, transaction ID, raw source bytes, source timestamp as supplied, and a UTC capture timestamp from the witness process's local clock. The timestamp records when the witness processes the observation after reading the ledger snapshot. Use witness sequence numbers for ordering even if that clock moves backward. Preserve repeated observations as separate entries if a later design supports continuous capture.
3. Link observations with SHA-256. For version 1, hash a compact JSON envelope encoded as UTF-8 with sorted keys, ASCII escaping, and separators of comma and colon with no spaces. Use the keys `version`, `sequence`, `ledger_id`, `transaction_id`, `source_timestamp`, `capture_timestamp`, `record_bytes`, and `previous_digest`. Use strings for IDs and timestamps, integers for version and sequence, and lowercase hexadecimal strings for raw source bytes and previous digest. Start sequence numbering at 1 and use 64 zero characters as the first previous digest. Store the computed digest as lowercase hexadecimal outside the hashed envelope.
4. Commit all 300 witness entries in one SQLite transaction. After commit, recompute the links and head from a fresh read-only snapshot, then print a JSON checkpoint with `version`, `entry_count`, and `final_digest`. Retain it separately from the witness database and provide it independently when verifying. If the write rolls back, the capture can be retried against the clean fixture. If the write commits and the original checkpoint is unavailable, repeat capture against the known clean fixture using a fresh witness database. Apply mutations only after the checkpoint is held.
5. Verification reads the witness from a single SQLite snapshot. Check contiguous sequence numbers, predecessor links, computed entry digests, supported version, and agreement with the explicitly supplied checkpoint. Return the observations from that snapshot as an immutable tuple only after every check passes. Comparison and reconstruction consume that tuple and abort on verification failure or a missing checkpoint.

## Comparison and reconstruction

Compare one read-only current snapshot per ledger to verified baseline entries keyed by ledger and transaction ID. Current snapshots use the baseline record parser and allow repeated and unexpected IDs. A missing key is a deletion. A current key absent from the baseline is unexpected. A present key whose rows contain no exact baseline copy is modified. Multiple byte-identical rows at a key are duplicates. Multiple byte-distinct rows at a key are conflicting versions. A key can have both duplicate and conflict findings. A modified source timestamp or JSON formatting change is a modification when the original bytes are absent.

The JSON report lists ledger status in A, B, C order and findings sorted by ledger and transaction ID. Each finding includes the count of valid current rows and the count of distinct byte variants for its key. Mark unreadable sources and sources with malformed rows incomplete, and suppress deletion findings for those ledgers. Other findings from valid rows in an incomplete ledger are provisional because unreadable rows could affect the result.

Reconstruction uses the verified tuple and the retained checkpoint. It creates `A.sqlite`, `B.sqlite`, and `C.sqlite` with the original `records` schema. Insert original record BLOBs in witness order within each ledger and read them back in assigned row ID order to validate the count, byte equality, and order. The separate `manifest.json` contains a copy of the supplied checkpoint values and lists each ledger by ID, database filename, and record count. Each record entry includes its transaction ID, witness sequence, source and capture timestamps, and SHA-256 of the raw source bytes.

Stage all files in a temporary sibling directory and publish them together after validation using Linux's no-replace directory rename. An existing destination, including one created during staging, blocks publication. Handled failures remove the staging directory. A filesystem that lacks no-replace directory rename support rejects publication. Abrupt process termination may leave a staging directory. Power-loss durability of publication has not been tested.

The recovery guarantee covers the observed record content and witness sequence. Physical SQLite layout and original row identities are outside the witness record, as are transactions that were never observed. The manifest records the checkpoint used for recovery. Verification still depends on the independently retained original.

## Controlled discrepancy fixture

| Ledger | Transaction | Injection | Expected finding |
| --- | --- | --- | --- |
| A | `TX-011` | Replace the original row with an altered amount | Modified |
| A | `TX-022` | Remove the original row | Deleted |
| B | `TX-033` | Add an exact copy of the original row | Duplicate |
| B | `TX-044` | Retain the original row and add a different version under the same ID | Conflict |
| C | `TX-055` | Replace the original row with a changed source timestamp | Modified |
| C | `TX-101` | Insert a new record absent from the baseline | Unexpected |

## Prototype acceptance criteria

- A clean fixture produces 100 records per source, 300 linked witness observations, and an independently retained checkpoint. A clean comparison produces zero discrepancies. Changing only JSON formatting triggers the exact-byte comparison.
- An invalid or incomplete baseline cannot yield a usable checkpoint. An interrupted witness write leaves no partial committed baseline. Exercise the retry path with the known clean fixture.
- The controlled fixture produces the six findings listed above with the expected ledger and transaction IDs and no additional findings. Focused fixtures exercise malformed input, repeated identical rows alongside conflicting variants, and a conflict with no original copy.
- Verification rejects a modified entry, an inserted or removed entry, reordered entries, a truncated suffix, a missing checkpoint, and an internally consistent rehash that disagrees with the retained checkpoint.
- With source files unavailable, reconstruction yields 100 records per ledger, byte-for-byte equal to the original fixture, with the original source timestamp strings intact. The metadata preserves witness sequence and capture timestamp, and capture order remains stable under a simulated backward clock step.

Tasks 002 through 004 implement and test capture, verification, comparison, and reconstruction.
