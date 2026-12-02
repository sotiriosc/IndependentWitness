# Temporal anchoring of decision history

Task 012 binds durable decision history to a local experimental temporal authority and a separately retained closure archive. It uses a typed decision-history commitment. The original version 1 witness checkpoint, receipt, and closure formats continue through their existing workflow.

## Identity, typed commitments, and receipts

Create a new history with an independently assigned, unique `history_id`. The identified decision-history format is version 2. It keeps the existing decision record encoding and binds identity at genesis using the `identified-genesis` purpose over canonical JSON containing the format version, identity, and original genesis digest. Two histories with distinct identities have different heads even when their policy, keys, and submissions are identical. Store the expected history identity through the verifier's trusted channel. A preserved copy retains the same identity. Legacy histories keep their original genesis and record format.

The typed commitment has envelope version 1 within the separate typed protocol. It contains the evidence type `decision-history`, history identity, history format version, public policy commitment, submission sequence, and decision-history head digest. Its SHA-256 digest covers canonical JSON prefixed by `IndependentWitness/typed-anchor/v1/evidence` and a NUL byte. The envelope carries the decision-history sequence, including rejected submissions. The policy commitment covers the public policy, and the decision-history head also binds the original initialization and key confirmation.

The authority selects the active reference state. It uses the existing temporal HMAC helper with the separate purpose `typed-evidence-receipt/v1` to authenticate receipt protocol version, session, tick, grid fingerprint, and typed evidence digest. Each receipt retains its typed envelope and authentication tag. Provisional verification checks membership in the current authenticated issuance log. The authority can receive a structurally valid commitment whose original evidence it has never inspected.

## Independent closure and verification

Typed closure format 2 uses a separate database and hash domain. Genesis hashes the session identity using the `closure-genesis` purpose. Closure hashes use `IndependentWitness/typed-anchor/v1/closure` followed by a NUL byte and canonical closure JSON. Each closure preserves the complete ordered set of exact typed receipts, including envelopes and tags, and links to the prior closure. The typed retained reference contains closure format version, session, tick, and digest. The SQLite authority and archive identify their formats, and the original archive and authority reject the typed stores.

The local experiment reuses Task 006's single-coordinator workflow. The authority lock serializes submission and closure. The coordinator verifies the archive against the independently retained current head and checks the finalized authority history against that archive before writing. The archive checks the expected predecessor when appending. Finalized verification uses exact receipt membership in the prefix pinned by the independently retained typed reference. It works without the authority database or its key. An authentic-looking HMAC alone is insufficient. This typed protocol runs locally and its separate-account deployment remains untested.

| Result | What the verification checks |
| --- | --- |
| Historical finalization | Exact typed receipt membership against the supplied independent closure reference |
| Cryptographic integrity | The caller's expected history identity, envelope format and policy commitment, and the exact preserved decision prefix through the committed head |
| Semantic replay | Fresh decisions and balances from the original bytes against separately supplied historical policy, initialization, and keys |
| External event truth | Unestablished |

Historical verification reads the committed prefix into one immutable snapshot within a SQLite read transaction. Semantic replay consumes that snapshot without reopening the evidence database. An appended suffix can remain outside the selected historical prefix. A rolled-back history missing any of that prefix fails the committed head check.

## Recovery and the finalization interval

Retain the identified decision history database, typed closure archive database, typed receipt, trusted history identity, and the authentic typed closure reference. Retain the original initialization, policy, historical source keys, and the compatible validation code separately. The custodian confirms and distributes the closure reference independently of the claimant. The verifier supplies that reference explicitly. The CLI models separate retention in memory. A closure preserves a commitment to the evidence. Recovery of original claims requires the preserved decision history bytes.

Decision commit, receipt issuance, and archive closure are separate steps in separate databases. Between decision commit and receipt issuance the history is locally committed. Between issuance and closure the receipt is provisional. A committed closure gains independently verifiable finalization once the custodian confirms its reference. If archive commit succeeds but authority progression fails, the coordinator detects disagreement and blocks future writes. Preserve the confirmed closure. Resume only after restoring a matching authority state from trusted custody, or retire that session. The experiment has no cross-database atomicity.

Rollback protection depends on custody of the authentic reference. An older reference authenticates its own prefix. A claimant-supplied or rolled-back reference alone cannot demonstrate current history. The prototype still shares one host. A privileged administrator or compromised custody can undermine these assumptions. Consistent false external evidence can be finalized and replayed, and logical ticks supply no independent UTC or external-event truth.

## Reproduce

```bash
python3 decision_anchor.py
python3 -m unittest discover -s tests -p test_decision_anchor.py -v
python3 -m unittest discover -s tests -p test_decision_anchor.py -k negative_control -v
python3 -m unittest discover -s tests -v
```

All 156 tests passed on Python 3.10.12 with SQLite 3.37.2, including all 138 prior tests and 18 new tests. The full suite requires local Unix socket binding for the existing archive tests. The CLI verified a provisional receipt before closure and finalized membership after closure. It removed the disposable source, operational, and authority databases, then verified integrity and replayed three decisions in order: accepted, rejected, accepted. It recovered two malformed `ff` byte strings and reconstructed balances of 700 and 400 cents. The last accepted claim was absent from the independent synthetic external journal.

The focused tests rejected another history, the legacy evidence type, policy or key substitution, edited records, a fully rehashed alternate chain, and a rolled-back prefix. They also rejected a key-forged historical receipt absent from the closure and a finalized structural commitment with incorrect findings. The two negative controls bypassed membership or semantic replay separately and triggered their ordinary rejection assertions. A snapshot test removed the evidence file after the authenticated read and still replayed the captured bytes.
