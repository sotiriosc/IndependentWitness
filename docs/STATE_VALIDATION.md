# Historical state continuity

Task 010 tests whether a separately supplied initial account state and retained transitions constrain claims that already pass isolated provenance and consistency checks. It uses synthetic integer cents in a separate SQLite database.

## Initial state and transfer policy

The trusted initializer supplies account identities, currencies, nonnegative integer balances, the sender and receiver source authorized for each account, and an allowlist of settlement authorities. Initial assignments reference the existing input registry and its roles. Initial balances come from the initializer, before any transfer is evaluated. The caller retains the initial commitment independently and supplies it when reopening the store. The registry and its keys remain trusted external inputs.

For a bundle that the existing validator corroborates, the state store checks the retained history and the optionally supplied latest reference. It distinguishes an already accepted event with the same evidence commitment from an accepted identity presented with different corroborated evidence. The store then checks account-specific sender and receiver authorization, settlement authorization, and currency. It verifies sufficient funds, checks both claimed prior balances against retained state, calculates the debit and credit itself, and compares the resulting balances with the claims. The model enforces conservation and excludes fees, overdrafts, conversion, and self-transfers.

An exact replay means the same three authenticated claim contents. Transport formatting, input order, and duplicate copies leave that commitment unchanged. A rejected proposal leaves the prior state intact.

## Persistence and references

A SQLite immediate transaction serializes reading current balances and deciding whether to append. Each accepted row stores a unique event ID, its evidence commitment, the full resulting balance map, the preceding state commitment, and the next sequence number. The row commits all of these together. Its sequence records accepted transition order. Concurrent requests can race for the next sequence, and the winner is determined by the write order. The experiment reads and verifies the full local chain before a write. It checks contiguous sequences, unique event identities, canonical payloads, and digest links.

The three commitments use SHA-256 with `IndependentWitness/state-validation/v1/`, the purpose name, a NUL byte, and compact, sorted, ASCII-escaped UTF-8 JSON.

| Purpose | Canonical contents |
| --- | --- |
| `initial` | Version, accounts sorted by identity with currencies, balances and source assignments, and sorted settlement allowlist |
| `evidence` | Role-keyed map of the three canonical claim digests from input validation |
| `transition` | Version, sequence, event identity, evidence commitment, previous commitment, and resulting balance map |

The latest reference is the sequence and its commitment. The experiment compares a supplied latest reference exactly and fails closed if it differs. Verification recomputes stored commitments and checks links. The transition database stores evidence commitments, so a later audit of the original claims needs the separately retained bundles. The existing witness checkpoints and temporal receipts remain separate from this state history.

## Reproduce

```bash
python3 state_validation.py
python3 -m unittest discover -s tests -p test_state_validation.py -v
python3 -m unittest discover -s tests -p test_state_validation.py -k negative_control -v
python3 -m unittest discover -s tests -v
```

The CLI uses disposable SQLite files. The full test suite requires local Unix socket binding for the existing archive tests.

## Observed results

All 122 tests passed on Python 3.10.12 with SQLite 3.37.2, including the 105 prior tests and 17 new tests. The standalone CLI produced the following results.

| Case | Isolated validation | Historical state continuity |
| --- | --- | --- |
| Genuine sequential transfers of 600 and 150 cents | Both corroborated | Both accepted against successive retained balances |
| Repeat a 600-cent expenditure from an obsolete balance | Corroborated | Rejected for insufficient retained funds |
| Fully consistent fabricated prior balances | Corroborated | Rejected because the prior balances differed |
| Valid source key used for another account | Corroborated | Rejected by account-specific authorization |
| Exact repeat and changed evidence under an accepted event ID | Both corroborated | Exact replay and conflicting reuse reported separately. Neither changed balances. |
| Later transfer with its required preceding balance transition omitted | Corroborated | Rejected because retained balances differed |
| Two concurrent 700-cent spends from 1,000 cents | Both corroborated | One accepted, one rejected. Final balances were 300 and 800 cents. |
| Restore the database to before its first accepted transfer | Corroborated on resubmission | The independently retained latest head blocked the write. Without that head, the restored database accepted the event again. |
| False external event with matching authorized claims and balances | Corroborated | Accepted as a proposed transition. The event was absent from the separate synthetic external journal. |

The focused tests exercised replay after balances returned to their original values, state and replay history after restart, deletion of an interior transition, and a simulated interruption after inserting a transition. The interruption left the previous head and balances intact. Tests independently recomputed all three commitment types. Bypassing the isolated consequence check also showed that the state validator independently rejects incorrect resulting balances.

The prior-state negative control substituted claimed resulting balances for the retained-state calculations. The normal rejection assertion failed because the fabricated input was accepted. The replay negative control bypassed the application guard and removed the database uniqueness constraint in a disposable store. The original transfer was accepted a second time when balances returned to their starting values, and the normal replay assertion failed. The unmodified paths passed.

## Limits

The initializer and source registry remain trust assumptions. Compromised authorized sources can agree on a fabricated new transfer that fits every configured constraint. The stored transition can establish local acceptance of a proposal. External occurrence and physical time remain unresolved.

A restored database can retain a completely valid prefix, along with the balances and replay history from that prefix. The local chain alone cannot tell whether a newer state once existed. Rollback detection depends on an authentic latest reference retained independently of the database and explicitly supplied when checking or accepting evidence. The demo models retention outside SQLite in the running experiment. It provides no external custodian or protection against rollback of both the database and the reference.
