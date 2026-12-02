# Adversarial audit of Tasks 001–012

Audited revision `1c28bad6e3e0e51c33ad0ccc475b7cecb858812c`. The audit reviewed all eight application modules and their trust boundaries. It preserved the application, the existing tests, and the evidence formats. All new probes used disposable synthetic data.

## Baseline and evidence

- All **156 existing tests passed**, with no reported skips, on WSL2 Linux 6.6.87.2 x86-64, Python 3.10.12, SQLite 3.37.2, and glibc 2.35. The baseline took 20.793 seconds. Local Unix socket binding was enabled for that test run. The runtime account was UID 1000 under a single-UID namespace mapping.
- All **seven existing negative controls** passed in a separate run. Their success means each deliberate fault triggered the expected rejection assertion.
- Two new controls in copied programs deliberately introduced a false rejection or discarded duplicate bytes. Both ordinary audit assertions failed with exit status 1 as expected. Neither affected the application checkout.
- The unmodified audit probe found a reproducibility defect when the Python integer parsing limit changed. Its independent balance oracle and byte-preservation checks passed. The integrated CLI again verified finalization and replay after deleting the disposable source, operational, and authority databases.

```bash
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s tests -k negative_control -v
PYTHONPATH=. python3 tests/adversarial_audit_probe.py
python3 decision_anchor.py
```

The [audit probe](../tests/adversarial_audit_probe.py) emits JSON with the observations and runs its two modified copies in temporary directories. The baseline command requires local Unix socket binding. Timings are descriptive of this run. Inspect the work counts independently of timing.

## Component and composition boundaries

| Component | What it verifies or records | Authority and composition assumptions |
| --- | --- | --- |
| `independent_witness.py` | Captures bytes and local processing timestamps, checks the witness chain against a supplied checkpoint, compares later snapshots, and reconstructs from verified observations. | Source writers control the original records. The witness operator controls capture, local time, and source configuration. Independent checkpoint custody protects the captured bytes. Reconstruction preserves records and capture order. The original DB layout and external truth remain outside the evidence. |
| `input_validation.py` | Checks shaped claims, HMACs, event and role binding, configured provenance, claimed balance effects, and referenced claims. | Signers and holders of their symmetric keys can author claims. The registry custodian supplies role, provenance, and key configuration. Distinct configured domains are an assumption about the sources. |
| `state_validation.py` | Verifies an initial pin and retained links, enforces account authorization and prior balances, and serializes accepted transfers with replay checks. | The initializer and registry operator control baseline balances and source authority. The DB custodian can restore an earlier valid prefix. The latest independently retained head is necessary to identify such rollback. Local acceptance is a proposed state transition. |
| `decision_history.py` | Stores originals, findings, policy and key confirmation, decision, and accepted state in a linked submission record. Structural mode checks links and stored state. Replay evaluates the preserved evidence again. | The operator controls what reaches the recorder. The verifier supplies the original policy and historical keys. The code and runtime define the rule semantics. An independent head authenticates the exact history. Shared evaluation code can repeat a shared mistake. |
| `temporal_reference.py` | Authenticates reference-state metadata and receipts, serializes active-state issuance and transitions, and orders logical ticks. | The authority controls its clock, writes, and HMAC key. Key holders can authenticate claims. The authority's receipt alone supplies neither independently archived membership nor physical time. |
| `state_anchor.py` | Checks the current archive head and finalized authority history before coordination. The archive checks an expected head and appends an exact issuance set. | The authorized coordinator and archive custodian control their respective stores. The verifier must obtain an authentic reference independently of the claimant. A historical pin authenticates a prefix. Archive commit and authority progression are separate operations. |
| `archive_service.py` | Restricts the version 1 socket API, checks kernel peer UID, and validates request framing. The client verifies chains against a supplied reference. | The custodian controls the service account, code, socket, and archive files. The coordinator is authorized to append. Read access follows socket reachability. Host administration and reference distribution are outside the protocol. |
| `decision_anchor.py` | Binds a typed history identity, policy, sequence, and head to an exact receipt. It verifies archived membership, structural integrity, and semantic replay on the same snapshot. | The verifier needs the expected identity, original policy and keys, preserved history bytes, and an independently retained typed closure reference. The typed protocol uses a local archive class. The version 1 socket service and its UID-isolation validation do not extend to typed custody. |

Composition authenticates the data each layer receives. No layer can infer that its own upstream participant fulfilled a physical, administrative, or disclosure obligation merely from a valid digest. A source can present false data before commitment, and a recorder can fail to receive or record a submission outside the captured history. A prior trusted reference establishes the prefix it names.

## Prioritized findings

### A-01 · Replay diagnostics depend on runtime configuration

- **Priority and status** · P1, medium severity. Demonstrated compatibility defect on the audited code.
- **Component and property** · Input validation and decision replay. Unchanged pinned evidence should replay under a compatible verifier configuration.
- **Preconditions** · An original malformed synthetic JSON record and a valid independent decision head. Recording and replay use different in-process Python integer parsing limits.
- **Reproduction and observation** · Run the audit probe and inspect `parser_compatibility`. Under limit 4300 the original was rejected as an invalid claim envelope. Under limit 640 the same original was rejected during integer parsing. Its disposition stayed `invalid_or_unauthenticated`, and structural verification against the same pin passed. Replay raised `semantic replay disagrees at submission 1`. Input validation persists `str(exc)`, and replay compares the complete canonical record. [Input findings](../input_validation.py#L163) · [Replay](../decision_history.py#L348)
- **Consequence and proposed correction** · An authentic historical decision can become unreplayable after a runtime or parser configuration change. Define protocol-level parser bounds and stable reason codes in a separately versioned policy. Keep explanatory runtime diagnostics outside the replay equality contract or explicitly define their canonical form. Preserve compatible historical decoders and add golden records tested across supported Python versions and settings.

### A-02 · Typed custody is a deployment boundary still to be enforced

- **Priority and status** · P1, high impact for a deployment that promises separate administration. Known gap confirmed by interface review. Distinct-account typed custody remains unexecuted.
- **Component and property** · Typed authority and archive. A compromised coordinator should lack direct access to custodian storage and trusted code.
- **Preconditions** · Task 012's local typed configuration. Task 008's separately reported three-UID result applied to the original witness archive protocol.
- **Reproduction and observation** · Compare the typed coordinator constructor with the version 1 service dispatch and storage-format checks. Run the typed CLI for the actual local path. `TypedAuthority` constructs a local `TypedClosureArchive`. The bounded Unix service serves `ClosureArchive` and rejects the typed storage format. No typed peer-credential or cross-UID filesystem enforcement was exercised. [Typed coordinator](../decision_anchor.py#L175) · [Socket dispatch](../archive_service.py#L128)
- **Consequence and proposed correction** · Local typed finalization relies on real custody outside the current deployment. Add a separately versioned typed service adapter over the existing typed archive primitives. Reuse exact expected-head checks, bounded transport, peer-UID enforcement, and client-side pin verification. Then run the Task 008 custody harness adapted to typed files under three actual UIDs. Include wrong-protocol rejection, SQLite sidecars, path ownership and replacement, interruption, and an independently held reference outside both database restore sets. Until those checks run, describe the typed archive as a same-host laboratory setup.

### A-03 · Authentic reference freshness is external to verification

- **Priority and status** · P1, high impact when a caller interprets a prefix as current. Known trust limitation demonstrated by existing tests.
- **Component and property** · State, decision, and closure references. Detect omitted history and distinguish independently authenticated historical membership from current completeness.
- **Preconditions** · A caller omits a latest pin, relies on an older authentic pin, or receives the reference from the claimant. Some local write APIs accept no latest pin. The holders of the stores and reference can change or restore them.
- **Reproduction and observation** · Run the prior rollback, alternate-history, and anchored-prefix tests in the baseline. A valid older decision prefix replayed without the latest pin. A rehashed alternate failed against the authentic pin. The typed verifier correctly accepted a historical prefix after later submissions. Coupled archive and authority rollback with a stale pin was demonstrated in the older archive suite.
- **Consequence and proposed correction** · A valid result can be incomplete with respect to the latest history. Keep explicit historical and current audit modes, require a trusted freshness reference for current audits and critical writes, and record the custodian's independently distributed reference. Define rotation, restore, and mismatch procedures.

### A-04 · Semantic replay can repeat an incorrect rule

- **Priority and status** · P1, high impact for claims of decision correctness. Common-mode failure demonstrated using a deliberate defect. The unmodified oracle cases passed.
- **Component and property** · State validation and decision history. Reproducing a decision and establishing its correctness are separate properties.
- **Preconditions** · The same defective rule runs during original validation and replay.
- **Reproduction and observation** · In `common_mode_negative_control`, the copied validator incorrectly rejected one valid transfer of one cent. The ledger then rejected the dependent submissions because their claimed balances followed the independent oracle. The copied program replayed its own eight rejections successfully and retained balances of 100 and 20 cents. Its ordinary independent check exited 1. The untouched checker matched all eight transfers, including exact depletion, and reached 0 and 120 cents.
- **Consequence and proposed correction** · A successfully replayed decision can be wrong under its intended rules. Keep versioned rule implementations, add external expected decisions from a deliberately independent accounting oracle, and review changes against fixed conformance vectors. Separately assess source independence and external evidence. The typed demo finalized and replayed a fabricated external event even with the unmodified rules.

### A-05 · Whole-history verification amplifies append work

- **Priority and status** · P2, medium availability and capacity impact. Bounded work measured. Exhaustion thresholds and denial-of-service effects remain untested.
- **Component and property** · Decision history and archive service. The workload should remain predictable as evidence grows.
- **Preconditions** · Accumulating decision records or closure traffic. Submitted evidence is full-fidelity, and readers may request full chains.
- **Reproduction and observation** · Inspect `bounded_scan_work`. The probe counted **120**, **2,016**, and **8,128** previously stored rows rechecked when admitting 16, 64, and 128 small submissions. The corresponding run times were about 0.61, 1.52, and 3.52 seconds. The count instrument called the original method for every row. Code review found that the version 1 service serializes an entire reply before comparing it with its response limit. Existing tests demonstrated a socket timeout on a stalled connection, which bounds connection I/O independently of database work.
- **Consequence and proposed correction** · Full scans increase cumulative append work and hold the writer lock longer. A full archive reply can exceed its transport limit. Define total evidence and work budgets, bounded reads or pages verified against independent pins, and an authenticated incremental verification strategy before scale claims. Test with bounded capacity and latency targets.

### A-06 · Event replay checks have local scope

- **Priority and status** · P2, medium impact where multiple histories share one claimed execution domain. Known scope limit confirmed by static review. Cross-history intake acceptance was not independently exercised.
- **Component and property** · Claim HMACs, accepted event uniqueness, and typed anchoring. Distinguish a receipt scoped to a history and a claim scoped to an event.
- **Preconditions** · Multiple histories can admit claims from the same registry and account policies. Each maintains its own event history.
- **Reproduction and observation** · Compare authenticated claim fields, state and decision event registries, and typed history identity. Existing tests rejected wrong-event replay, same-history reapplication, cross-session receipt substitution, and a receipt for another history. Claims carry event identity, while history identity is attached at later commitment. There is no global intake uniqueness policy.
- **Consequence and proposed correction** · Independent historical membership does not imply unique application across a fleet. Define whether history is a copy, a new execution domain, or an audit stream. If global uniqueness is required, design signed intake-domain scope and trusted shared deduplication as a separate policy. Preserve existing protocol semantics.

### A-07 · Source file identity relies on trusted capture configuration

- **Priority and status** · P2, medium data-quality impact. Static concern. Same-file aliases among source inputs were not exercised.
- **Component and property** · Witness capture and comparison. Source labels should correspond to the intended distinct inputs.
- **Preconditions** · The operator or storage configuration controls the paths assigned to ledger identities.
- **Reproduction and observation** · Review `capture` and `read_baseline`, and compare the existing source-witness collision test. Capture checks each source against the witness path and enforces the expected transaction IDs per source. It relies on configuration for pairwise source identity. The witness authenticates the record under the configured ledger label. [Capture](../independent_witness.py#L188)
- **Consequence and proposed correction** · Configured labels can overstate source diversity. Authenticate source identity where available, validate pairwise file identity as an operational guard, and retain source provenance separately. Different files alone still provide no proof of organizational independence.

## Adversarial coverage and test quality

| Area | Evidence and result |
| --- | --- |
| Malformed inputs and serialization | Existing socket framing, duplicate-key, UTF-8 and malformed-reply tests passed. The added probe stored three invalid originals, including an exact duplicate, in byte order. Independently signed reformatted evidence remained valid and deduplicated while preserving the original bytes. This does not establish cross-runtime conformance. See A-01. |
| Authentication, policy, and evidence-type separation | Existing assertions rejected wrong HMAC keys, unauthorized source roles or accounts, legacy evidence in typed storage, mismatched history identity and policy, and a key-forged receipt absent from the pinned archive. No new bypass was confirmed. |
| Races and interrupted writes | Real competing SQLite workers serialized spend and decision appends. Controlled exceptions and a simulated lost acknowledgement exercised decisions after archive or SQLite writes. These are not OS crash or power-loss tests. |
| Changes after successful verification | Existing tests substitute or remove disposable storage after the verified read. Their consumers still use the fixed in-memory snapshot. The typed snapshot test confirms one history read. This gives no guarantee about later freshness or outputs after they leave controlled storage. |
| Provisional versus finalized and stale references | The integrated CLI observed `provisional_before_closure=true` and `finalized_before_closure=false`. After closure it verified membership and replayed accepted, rejected, accepted. The earlier tests exercised rollback, counterfeit pins, stale writes and authority/closure mismatch. |
| Authorization and separate custody | The version 1 local tests used real peer-UID comparisons. The three-UID Task 008 result is independently reported, not a local Task 013 run. No typed service or separate-account negative test was executed. |
| Coverage of expected calculations | Witness and state tests include independent SHA-256 calculations and expected transitions. Other tests intentionally use production claim generators, packers, or canonicalization helpers and primarily establish consistency. The new oracle supplies amounts, balances, canonical payloads and HMACs independently. Most audit claims still use this code and Python runtime. |
| Controlled mocks | Existing tests use real databases and sockets in core paths. Mocks inject failures, simulate delayed steps, or assert that excluded source paths are unused. The excluded-path mock gives no evidence of OS file denial. The newly copied fidelity control discarded one duplicate, and the ordinary exact-byte assertion detected it. |

## Unexecuted and unresolved

Typed separate-account deployment, actual unauthorized users for typed custody, other Python versions or implementations, OS-level kill and power-loss tests, archive saturation, multiple custodians or coordinators, hostile host administration, and externally verified physical time were outside the executed evidence. Suspected authorization or integrity bypasses were evaluated through static review and existing synthetic regression scenarios. No unexpected baseline failure or new unauthorized access was observed. Passing this audit leaves the documented limits and untested boundary conditions open.
