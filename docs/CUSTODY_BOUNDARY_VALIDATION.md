# Custody boundary validation

## Executed results

All 83 existing tests passed on Linux with Python 3.10.12 and SQLite 3.37.2. The local Unix sockets required binding permission outside the workspace sandbox. The archive service and coordinator test processes ran under UID 1000. They exercised socket submission, closure, and finalized verification. Actual Linux peer credentials rejected an append when the service expected a different UID. The test did not launch a third identity. The service tests observed a private storage directory using mode `0700`, a database file using `0600`, and a socket using `0660`. The client test guard checked for direct file dependency and did not test filesystem denial.

No usable local container runtime, container socket, or UID mapping helper was available. The current namespace maps just one UID and one GID. An unprivileged child namespace could map the current identity as namespace UID 0, but it still mapped only one UID and GID. Attempting to switch to UID and GID 21001 failed. The new harness compiled and refused to run both under the ordinary account and in the one-ID namespace. A separate single-UID SQLite smoke check created real `-journal`, `-wal`, and `-shm` files and rolled back the test update. It did not exercise cross-account access.

**The distinct-account experiment remains unexecuted.** No host accounts, software, or security settings were changed.

## Reproduce the distinct-account experiment

Run the [harness](../tests/custody_boundary_probe.py) only in an already available disposable Linux environment with Python 3.10+ and support for three mapped UIDs, a supplemental GID, real Unix socket credentials, and an ordinary Linux filesystem. Its launcher needs enough privileges **inside the disposable environment** to set numeric child credentials and own the temporary directory. The service and all probe workers run unprivileged. It creates no accounts. All probes target disposable synthetic fixtures under a new temporary directory.

```bash
python3 tests/custody_boundary_probe.py --disposable-linux
```

For an already available Docker engine and a trusted Python image present locally, the following is an offline launch example. Set `PYTHON_IMAGE` to that image. This command is unexecuted in the current environment.

```bash
docker run --rm --pull=never --network=none --read-only --user 0:0 \
  --security-opt=no-new-privileges --cap-drop=ALL --cap-add=CHOWN \
  --cap-add=DAC_OVERRIDE --cap-add=FOWNER --cap-add=SETUID --cap-add=SETGID \
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777 -v "$PWD:/src:ro" -w /src "$PYTHON_IMAGE" \
  python3 tests/custody_boundary_probe.py --disposable-linux
```

Keep the resulting JSON report outside the fixture databases. It records worker UIDs, effective GIDs, supplementary groups, ownership and modes read from the filesystem, the independently retained head, and the result of each probe. For the existing regression suite, run `python3 -m unittest discover -s tests -v` on Linux with local Unix socket binding permitted.

### Planned identities and filesystem layout

These are harness settings. The recorded JSON will show the effective values after execution.

| Role or object | Owner or identity | Mode or access |
| --- | --- | --- |
| Custodian, coordinator, and third peer | UIDs and primary GIDs 21001, 21002, and 21003 | Shared supplemental IPC GID 21004 |
| Archive directory and database | Custodian | `0700` and `0600` |
| Socket directory and socket | Custodian, IPC group | Setgid directory `2750`, socket `0660` |
| Coordinator directory and key | Coordinator | `0700` and `0600` |
| Trusted program directory and files | Disposable environment administrator | `0555` and `0444` |
| Retained reference directory and reference files | Custodian | `0755` and `0444` |

### Pending probes

| Boundary | Harness probe |
| --- | --- |
| Coordinator socket workflow | Verify a synthetic witness checkpoint, submit, check provisional evidence, finalize, and verify historical membership with the custodian-confirmed head. |
| Archive file and coordinator key | Authenticate using the coordinator's own key, then attempt read, write, unlink, rename, and replacement operations on the archive. Each filesystem probe requires `EACCES` or `EPERM`. |
| SQLite auxiliary files | While the service is stopped, create and hold real rollback-journal and WAL/SHM files separately in the custodian process. Confirm each exists before the coordinator attempts read and write opens. Roll back the custodial test update. |
| Endpoint, program, and reference integrity | Try to unlink or replace the socket and open or replace the trusted program files and confirmed reference. |
| Unauthorized third peer | Confirm socket access with a read of the current head, attempt an append, require the service's `unauthorized` error, and confirm the head did not change. |
| Reverse boundary and key separation | Confirm the custodian can initialize and retain the archive while read and write opens on the coordinator's key and authority database fail. |

## Reference custody and administrator risk

The **custodian** is trusted to inspect the archive, confirm the latest authentic session ID, tick, and digest, and distribute that reference through a channel independent of the claimant. The coordinator holds a received copy and explicitly supplies it to the client. The harness models delivery using a custodian-owned directory that the coordinator can read. A verifier or independent reviewer must retain the latest authentic reference outside both database rollback domains to detect rollback of the archive itself.

A privileged administrator of the shared host can change permissions, alter custody files, read process memory, or replace the services. An authorized coordinator can still submit false evidence. A custodian who controls the archive and all copies of its reference can present a rewritten or rolled-back history. Filesystem permissions also leave availability, physical time, and original input truthfulness unresolved. [Deployment and service limits](ARCHIVE_CUSTODY.md)
