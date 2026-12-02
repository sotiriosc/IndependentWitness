# Independent archive custody

Task 007 runs the existing SQLite closure archive in a separate custodian process. The coordinator uses a Unix socket and never needs the archive path. The service preserves the existing closure serialization, digests, witness checkpoints, and receipt format.

## Service protocol

Use a filesystem Unix stream socket on Linux. Each connection carries one request and one response. A four-byte unsigned big-endian length prefixes each UTF-8 JSON payload. The length excludes the header. Requests are limited to 256 KiB and responses to 4 MiB. The client uses a two-second deadline across connect, send, and receive. The server uses a two-second socket I/O deadline per accepted connection.

A request has exactly the fields `version`, `op`, and `args`. Wire version is integer `1`. Duplicate object keys, invalid JSON, and unsupported fields or operations are rejected. A success has `version`, `ok: true`, and `result`. An error has `version`, `ok: false`, and `error`. Error codes are `invalid_request`, `unauthorized`, `rejected`, `unavailable`, and `response_too_large`. Incomplete connections may close without a reply. The service never takes a database path or query from a request.

| Operation | Exact argument fields | Result |
| --- | --- | --- |
| `head` | Empty object | Current session ID, tick, and digest. Treat this as a reported head until independently confirmed. |
| `chain` | `expected` archive reference | Canonical closure chain ending at the exact expected current head. |
| `append` | `expected` archive reference and `closure` | New head after a valid next closure commits. The peer UID must be the authorized coordinator UID. |
| `verify` | `reference`, `receipt`, and `checkpoint` | Membership boolean and closure chain through the supplied historical reference. |

The client checks the service peer UID before sending a request. It recomputes the chain against the caller's supplied reference, verifies membership locally, and checks append acknowledgements against the submitted closure. It never retries an append or updates the caller's trusted reference. The original [closure protocol](STATE_ANCHOR.md) still governs commit ordering and recovery. If a reply is lost after append commits, the custodian must confirm the committed head independently. A disagreement between the databases blocks further coordinator writes.

## Reproduce

Run on Linux with local Unix socket binding permitted. The suite starts service subprocesses using temporary databases, exercises the existing coordinator through the socket, and uses a real kernel credential mismatch to check unauthorized append rejection. Its client-side SQLite guard fails the workflow if the coordinator attempts to open the archive.

```bash
python3 -m unittest discover -s tests -p test_archive_service.py -v
python3 -m unittest discover -s tests -v
```

## Separate-account deployment

Use distinct, already provisioned unprivileged accounts for the **custodian** and **coordinator**. Provisioning accounts and assigning group memberships require separate human approval. The accounts should have access to reviewed program files they cannot modify through each other's writable directories.

1. Give the custodian a private storage directory with mode `0700`. Keep the archive itself custodian-owned with mode `0600`. Keep the coordinator's authority database and key under coordinator-only storage. The archive service does not need the authority key.
2. Use a short socket path in a separate, custodian-owned directory. Use a pre-provisioned shared IPC group, and give the directory that group and mode `2750` so it is searchable by the group and new socket files inherit the group. Ancestors must let the intended accounts reach the socket while protecting it from replacement. The service creates the socket with mode `0660`. Group membership permits connection. The kernel peer UID check also requires an exact coordinator UID for appends.
3. As the coordinator, create the authority with the existing `TemporalAuthority(..., create=True)` API and deliver its session ID to the custodian through a trusted channel. As the custodian, run the following with your chosen private database path, shared socket path, and the coordinator's verified numeric UID.

   ```bash
   python3 archive_service.py init "$ARCHIVE_DB" "$AUTHORITY_SESSION_ID" > "$GENESIS_REFERENCE"
   python3 archive_service.py serve "$ARCHIVE_DB" "$ARCHIVE_SOCKET" --coordinator-uid "$COORDINATOR_UID"
   ```

4. Have the custodian deliver the authentic genesis reference and custodian UID independently to the coordinator. The coordinator supplies that reference to the existing workflow. For example, with environment variables pointing to the coordinator's private authority database and key, the retained reference, the socket, and a retained witness checkpoint, run the following as the coordinator.

   ```bash
   python3 - <<'PY'
   from dataclasses import asdict
   import json
   from os import environ
   from pathlib import Path
   from archive_service import ArchiveClient
   from independent_witness import Checkpoint
   from state_anchor import AnchoredAuthority, ArchiveHead
   from temporal_reference import TemporalAuthority

   authority = TemporalAuthority(Path(environ["AUTHORITY_DB"]),
                                 Path(environ["AUTHORITY_KEY_FILE"]).read_bytes())
   archive = ArchiveClient(Path(environ["ARCHIVE_SOCKET"]),
                           custodian_uid=int(environ["CUSTODIAN_UID"]))
   reference = ArchiveHead(**json.loads(Path(environ["TRUSTED_REFERENCE"]).read_bytes()))
   checkpoint = Checkpoint.read(Path(environ["WITNESS_CHECKPOINT"]))
   coordinator = AnchoredAuthority(authority, archive)
   receipt = coordinator.submit(checkpoint, expected=reference)
   closure = coordinator.advance(expected=reference)
   print(json.dumps({"receipt": asdict(receipt),
                     "candidate_reference": asdict(closure.reference())}))
   PY
   ```

5. After each closure, have the custodian confirm and distribute the new head through the trusted channel. Retain the confirmed reference independently of both databases. Treat it as an explicit input for the next operation. When restarting after an abrupt stop, the custodian must confirm that the old service has exited before removing any stale socket. The service refuses to replace an existing endpoint.

### Manual permission test · Unexecuted

Task 008 prepared a disposable Linux harness for this and the other custody boundaries. Its distinct-account run remains unexecuted. [Validation results and harness instructions](CUSTODY_BOUNDARY_VALIDATION.md)

After provisioning the accounts, complete one closure over the socket as the coordinator. Then, **as that same coordinator**, run this non-mutating write-open probe against the real archive path. The probe must fail with `PermissionError`. An unexpected success means the archive is writable at the OS boundary even if the socket protocol works.

```bash
python3 - "$ARCHIVE_DB" <<'PY'
import os
import sys

try:
    fd = os.open(sys.argv[1], os.O_WRONLY)
except PermissionError:
    print("PASS: coordinator cannot open archive for writing")
else:
    os.close(fd)
    raise SystemExit("FAIL: coordinator can open archive for writing")
PY
```

## Observed results and limits

The 14 socket tests and all 69 prior tests passed on Python 3.10.12 with SQLite 3.37.2. The tests used one operating-system account and separate processes. They showed authorization by actual kernel peer UID, protocol and response validation, custody without client-side archive access, continuity on restart, authority rollback detection, and fail-closed handling after a committed append acknowledgement was lost. The distinct-account permission probe remains unexecuted.

The server handles one connection at a time. A local peer that can connect can queue requests, occupy the service up to its I/O deadline per connection, and trigger archive scans. There is no rate limit or hard deadline on SQLite work. Chains are returned whole, so a sufficiently large archive can exceed the response limit and block coordinator operations. The protocol provides no availability guarantee.

The same-account experiment does not provide administrative independence. Separate unprivileged accounts prepare a filesystem boundary, and a privileged administrator still controls the host. A compromised authorized coordinator can submit false new evidence. Archive rollback can defeat stale or compromised reference custody. Physical time and original input truthfulness remain unresolved.
