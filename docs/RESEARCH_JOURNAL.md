# Research journal

## 2026-12-02 · Task 013

**Locally observed.** All 156 baseline tests passed on WSL2 Linux with Python 3.10.12 and SQLite 3.37.2. All seven existing negative controls passed. The standalone audit checked eight independently calculated transfers and preserved the order and bytes of malformed and duplicate originals. Two temporary modified copies caused the ordinary balance and fidelity assertions to fail. The first copy still replayed its own incorrect decisions. An unchanged pinned history failed semantic replay under a different in-process Python integer parsing limit because its stored diagnostic text changed. Structural verification and the input's rejection classification agreed.

**Priorities and limits.** Stabilize committed diagnostics, enforce typed archive custody under separate identities, and keep latest-reference custody and independent rule conformance distinct from replay. Bounded measurements confirmed repeated whole-history work. Other Python versions, actual typed separate-account enforcement, power-loss behavior, and exhaustion thresholds were unexecuted. Application code and evidence formats were preserved. [Audit report and reproduction](ADVERSARIAL_AUDIT.md)

## 2026-12-02 · Task 012

**Locally observed.** All 156 tests passed on Python 3.10.12 with SQLite 3.37.2, including the 138 prior tests and 18 new tests. The CLI finalized a typed receipt for a three-submission decision history. After deleting the disposable source, operational, and authority databases, verification reproduced two acceptances and one rejection, recovered both malformed inputs, and reconstructed balances of 700 and 400 cents. The last accepted claim was absent from the synthetic external journal. The focused tests rejected a key-forged receipt, another history, changed evidence and findings, a fully rehashed alternate history, and rollback. Finalized membership was valid for a commitment to incorrect recorded findings, and semantic replay rejected it. Both bypass controls triggered the corresponding rejection assertions.

**Implementation decisions and limits.** The identified history format binds a separate identity at genesis. The typed authority and closure archive use separate formats and reuse existing consistency and progression checks. Verification replays the immutable decision prefix authenticated by the receipt. Custody of the original evidence, trusted policy and source keys, expected identity, and an authentic independent reference remain necessary. Commit, receipt issuance, and closure are separate steps. Separate-account deployment and independent physical time remain unverified. [Protocol and recovery](DECISION_ANCHOR.md)

## 2026-12-02 · Task 011

**Locally observed.** All 138 tests passed on Python 3.10.12 with SQLite 3.37.2, including 122 prior tests and 16 new tests. The standalone demo removed the source and operational databases and reproduced four decisions from the preserved history. Replay recovered both malformed inputs byte-for-byte and reconstructed two accepted transitions with balances of 700 and 400 cents. The last accepted transfer did not occur in the independent synthetic external journal. Structural verification accepted rehashed findings or balances under a counterfeit reference. Semantic replay rejected the discrepancies. A negative control substituting structural verification for replay triggered the expected rejection assertion.

**Implementation decisions and limits.** Evidence, findings, the decision, and its state transition share one SQLite row and transaction. The original input and transfer rules are reused for replay. Historical keys remain external, and policy and key confirmation are bound to the history. The authentic latest reference detected an alternate chain and rollback. Without that reference, an authentic older prefix replayed successfully. Local acceptance and repeatable reasoning leave external occurrence and physical time unresolved. [Protocol and results](DECISION_HISTORY.md)

## Task 010 · Independent source review reported by the project owner

The supplied review approved Task 010 within its experimental scope after reviewing the implementation, adversarial tests, and protocol. It cited the reported 122 passing tests, including 105 preserved tests and 17 new tests, and both negative controls. The reviewer did not independently execute the suite. The following Task 010 entry records the local execution.

## 2026-12-02 · Task 010

**Locally observed.** All 122 tests passed on Python 3.10.12 with SQLite 3.37.2, including the 105 prior tests and 17 new tests. The CLI accepted genuine sequential transfers and rejected corroborated proposals with obsolete or fabricated prior balances, unauthorized account use, missing prior effects, and reused event identities. Of two concurrent 700-cent spends against 1,000 cents, one committed and the other was rejected. Independently recomputed commitments matched the stored history, and interruption after an insert left the previous state intact.

**Negative controls and limits.** Trusting claimed resulting balances made the fabricated-prior rejection assertion fail. Bypassing the replay guard and SQLite uniqueness made the original transfer commit again after balances returned to their initial values. A validly linked rollback reopened replay when only genesis was pinned. The independently retained latest reference blocked the rolled-back write. A fabricated external non-event with authorized sources and balances matching retained state was accepted as a proposed transition. Initialization, source keys, independent reference retention, and external occurrence remain separate trust assumptions. [Protocol and experiment](STATE_VALIDATION.md)

## 2026-12-02 · Task 009

**Locally observed.** All 105 tests passed on Python 3.10.12 with SQLite 3.37.2, including all 83 prior tests and 22 new tests. The standalone comparison found shared-upstream claims insufficient in all three cases. Authenticated agreement corroborated both the genuine and misstated transfers. Consequence validation detected that the 400-cent claim disagreed with the 250-cent debit and credit, while fully colluding sources still corroborated a false non-event. Negative controls bypassing authentication and consequence checks triggered the corresponding wrong-key and incorrect-debit assertions. No unexpected test failures were observed.

**Trust boundary.** The independent synthetic journal scored results after validation. The validator saw only signed claims and the configured registry, where independence remains an assumption. Original bytes, including invalid inputs, remain available beside the findings. Digests bind referenced claims, and balances support consistency checks. Neither establishes physical time or input truth. [Protocol and experimental results](INPUT_VALIDATION.md)

## Task 008 · Independent validation reported by the project owner

The supplied independent review covered commit `f04c81155fab8684a54e67d4692c4d518a7103ee`. It reported 83 passing regression tests, three actual Linux UIDs, 31 permission probes returning `EACCES`, rejection of an unauthorized third-identity append, and verification of all 300 witness observations. The custody test failed in both negative controls, one with weakened archive permissions and one with append authorization disabled. Privileged administrator resistance remains unproven. These are independently reported results. The Task 008 entry below describes the earlier local run.

## 2026-12-02 · Task 008

**Observed.** All 83 existing tests passed on Python 3.10.12 with SQLite 3.37.2. The suite demonstrated same-UID socket operation and rejection of a peer whose real kernel UID differed from the configured append UID. It observed the private archive directory, database, and socket modes. A separate single-UID SQLite check created real rollback journal, WAL, and SHM files. The available unprivileged user namespace still mapped one UID and one GID, and switching to a second unprivileged identity failed.

**Pending and trust boundary.** The disposable Linux harness compiled and rejected the insufficient UID mappings. Its separate-account access probes remain unexecuted. The custodian is trusted to confirm and distribute the latest authentic reference, and a relying verifier must retain a copy outside both databases' rollback domains. Host administrators can still compromise both roles. [Boundary results and reproduction](CUSTODY_BOUNDARY_VALIDATION.md)

## 2026-12-02 · Task 007

**Observed.** All 83 tests passed on Python 3.10.12 with SQLite 3.37.2, including the 69 prior tests. Fourteen new tests exercised the local Unix socket service and its storage setup. A kernel peer UID mismatch rejected appends, malformed requests and responses failed closed, and the coordinator finalized and verified evidence without opening the archive file. Restart preserved the archive. Authority rollback and a simulated lost acknowledgement after a committed append both blocked inconsistent coordinator writes.

**Implementation decisions and limits.** The service reuses the closure archive and exposes four size-bounded JSON operations. The client pins the custodian UID and rechecks chains against caller-supplied references. Socket binding required approval outside the workspace sandbox. The tests used separate processes under one UID. The distinct-account write-open probe was not executed, and the experiment makes no claim of administrative independence. Serial handling and whole-chain replies leave availability limits. [Protocol and deployment](ARCHIVE_CUSTODY.md)

## 2026-12-02 · Task 006

**Observed.** All 69 tests passed on Python 3.10.12 with SQLite 3.37.2, including the 54 prior tests. A separate CLI run used the checkpoint from 300 verified observations. Its receipt was provisional before tick 1 closed and finalized afterward. Tests showed that an intact archive blocked coordinator writes after authority rollback, state removal, stale-row restoration, issuance-log replacement, and a simulated interruption between database commits. An HMAC-valid forgery failed archived membership, while the original finalized receipt verified with the authority database and key unavailable.

**Implementation decisions and limits.** A single authorized coordinator serializes submissions and closure with the authority's write lock. Closure commits independently to an append-only archive before authority progression. Verifiers supply an independently retained session, tick, and digest. The matching pin detected archive rollback and rewrite. Rolling back both databases with a stale pin allowed a competing history. Active-state rollback erased a provisional receipt, and a false commitment accepted before closure could be finalized. These results establish neither trusted physical time nor input truth. [Protocol, recovery, and experiments](STATE_ANCHOR.md)

## 2026-12-02 · Task 005

**Hypothesis.** An unpredictable, changing random color grid might provide a time reference for captured evidence. Once a grid is visible, anyone can reuse it. The experiment tested whether binding the existing witness checkpoint to an authority-selected active tick could prevent backdated submissions.

**Observed.** On Python 3.10.12 with SQLite 3.37.2, `python3 -m unittest discover -s tests -v` passed all 54 tests, including the 41 prior tests. The CLI began with a checkpoint verified against 300 observations. A different commitment passed both the self-reported timestamp and copied-grid controls. Its submission to closed tick 1 was rejected, and the original tick 1 receipt remained valid only for the original checkpoint. The alternate received a tick 2 receipt. Tests showed that database rollback reopens the earlier tick and that a party with the HMAC key can authenticate a historical receipt absent from the issuance log.

**Implementation decisions and limits.** One simulated authority binds the single checkpoint covering three ledgers. SQLite serializes advancement and receipt acceptance. Domain-separated HMAC covers receipts and state metadata with separate purposes. The real experiment used a random key held outside the repository and the authority database. Logical ticks carry no independent UTC guarantee. The protocol depends on key custody and protection against rollback, and it leaves origin time and input truth unresolved. [Protocol and experiment](TEMPORAL_REFERENCE.md)

## 2026-12-02 · Task 004

**Observed.** On Python 3.10.12 with SQLite 3.37.2, `python3 -m unittest discover -s tests -v` ran 41 tests and all passed, including the 31 prior tests. In a separate CLI run, comparison found six discrepancies after mutation. After all three experimental sources were deleted, reconstruction recovered 100 records per ledger and comparison reported zero discrepancies. Tests checked all 300 recovered records against separately saved originals, including a noncanonical record and its timestamp spelling. They also checked manifest metadata, rejection of a fully rehashed witness against the original checkpoint, unchanged inputs, destination collision handling, and cleanup after simulated output failures.

**Implementation decisions.** Reconstruction uses the immutable observations returned by verification and the supplied checkpoint. The shared ledger writer preserves each record BLOB, and reconstruction validates each staged ledger's ordered bytes before publication. The separate manifest records witness metadata and per-record SHA-256 digests. Linux no-replace directory rename publishes the completed directory and protects a destination created during staging.

**Limitations.** Recovery covers observed record content and witness order. Original physical SQLite layout, row identities, and unobserved transactions fall outside the captured evidence. Verification depends on the original checkpoint, and capture times remain local processing timestamps. Abrupt termination may leave a staging directory. Power-loss durability was outside this experiment.

## 2026-12-02 · Task 003

**Observed.** On Python 3.10.12 with SQLite 3.37.2, `python3 -m unittest discover -s tests -v` ran 31 tests and all passed, including the 21 Task 002 tests. A separate CLI run emitted zero findings before mutation and exactly six afterward. Tests checked byte-only formatting changes, overlapping findings, incomplete-ledger handling, read-only and deterministic reports, failure on unverified witness data or checkpoints, and fixture mutation rollback across ledgers after a simulated write failure. One test changed the witness database after verification and confirmed that comparison still used the original verified observations.

**Implementation decisions.** Verification returns a tuple of frozen observations from the snapshot it authenticated. Comparison uses exact original bytes and shared source-record validation, allowing duplicate and unexpected IDs in current sources. It reports per-ledger status and row and variant counts for each finding. The mutation command requires the original fixture and writes all three ledgers in one SQLite transaction.

**Limitations.** Each source snapshot is taken separately. Findings describe differences visible in those snapshots, and their cause requires separate evidence. Incomplete ledgers have no deletion findings, and their other findings are provisional. Capture timestamps are local witness processing times assigned after reading each ledger snapshot. Checkpoint custody and the common-host trust boundary remain as in Task 002.

## 2026-12-02 · Task 002

**Observed.** On Python 3.10.12 with SQLite 3.37.2, `python3 -m unittest discover -s tests -v` ran 21 tests and all passed. A separate CLI run generated three 100-record ledgers, captured 300 observations, and verified them against its retained checkpoint. Tests checked byte preservation with noncanonical source JSON, independent recomputation of the canonical hashes, read-only access, malformed and incomplete baselines, rollback and retry after a simulated interruption, missing and incorrect checkpoints, and detection of edited, missing, inserted, reordered, truncated, and fully rehashed entries. A simulated backward clock step preserved contiguous ingestion order.

**Implementation decisions.** The fixture uses stable transaction IDs, integer amounts in cents, and fixed source timestamps. Capture traverses one read-only SQLite snapshot per source in A, B, C order, then commits the witness schema and all observations together. A separate read-only check of the committed chain must succeed before capture emits the checkpoint. Verification requires the version, exact count, and digest from that retained checkpoint. The CLI leaves checkpoint custody to the reviewer. A completed witness is never overwritten by a second capture.

**Limitations.** Sequence establishes ingestion order. Source and capture timestamps have no independent time guarantee, and the local processes and files share a host. Capture requires a quiescent fixture and source snapshots occur separately. If capture commits and checkpoint handoff fails, repeat capture with a fresh witness database and a known clean fixture. The rollback test simulates an interruption in software. Power-loss behavior and genuine custody separation were outside this experiment. Integrity verification depends on an authentic checkpoint and does not establish original input truthfulness.

## 2026-12-02 · Task 001

**Observed.** The repository had no tracked files or commits at inspection. The local `python3 --version` command reported Python 3.10.12. No application code or mechanism tests were run for this documentation task.

**Design decisions.** Replicate 100 generated transactions across three ledger files to give each source the same controlled starting data. Capture and compare each ledger separately across 300 total witness observations. Retain byte-exact records and both timestamp fields, and use an independently supplied checkpoint to verify the captured chain. Quiesce fixture writers around capture and comparison to make test outcomes deterministic.

**Assumptions.** The fixture generator and witness behave as designed through capture. The reviewer can retain the checkpoint independently of the witness file. The host clock is available as a reporting input with unknown accuracy and trustworthiness.

**Unresolved hypotheses**

- An independent time source may bound when a witness observation existed. What time bounds and uncertainty can a verifier establish, and which clock or service assumptions remain?
- An unpredictable, time-bound state may provide freshness evidence. Who supplies and commits to it, and under what assumptions can a verifier bound when it became knowable?
- Explicit dependencies may establish a partial causal order. Which records and dependency claims are required, and which relationships remain ambiguous?
- Multiple witnesses may improve confidence in observations when their failure domains differ. How should they exchange checkpoints, compare overlapping observations, and report disagreement?
- Hardware isolation and separately controlled storage may change what a compromised administrator can alter. Which attacks remain possible under realistic control of the host, clock, storage, and checkpoint custody?
