"""Run real distinct-UID custody probes inside a disposable Linux environment."""

import argparse
from contextlib import closing, contextmanager
from dataclasses import asdict
import errno
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep


CUSTODIAN, COORDINATOR, THIRD, IPC_GROUP = 21001, 21002, 21003, 21004
APPLICATION = ("archive_service.py", "state_anchor.py", "temporal_reference.py", "independent_witness.py")
SCRIPT = Path(__file__).resolve()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def denied(results, probe, operation):
    try:
        operation()
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM):
            raise
        results[probe] = errno.errorcode[exc.errno]
    else:
        raise RuntimeError(f"permission probe unexpectedly succeeded: {probe}")


def open_file(path, mode):
    os.close(os.open(path, mode))


def read_write_probes(results, label, path):
    for operation, mode in (("read", os.O_RDONLY), ("write", os.O_WRONLY)):
        denied(results, f"{label}_{operation}", lambda: open_file(path, mode))


def permissions(path):
    info = path.stat()
    return {"uid": info.st_uid, "gid": info.st_gid, "mode": f"{stat.S_IMODE(info.st_mode):04o}"}


def worker(role, root, arguments):
    # Workers run from the immutable staged copy under the kernel-assigned identity.
    from archive_service import ArchiveClient, ArchiveServiceError
    from independent_witness import Checkpoint, capture, generate_fixtures, verify
    from state_anchor import AnchoredAuthority, ArchiveHead, Closure, ClosureArchive
    from temporal_reference import Receipt, TemporalAuthority

    identities = {
        "prepare": COORDINATOR, "submit": COORDINATOR, "verify": COORDINATOR,
        "probe_aux": COORDINATOR, "init": CUSTODIAN, "retain": CUSTODIAN,
        "hold_aux": CUSTODIAN, "third": THIRD,
    }
    uid = identities[role]
    require(os.getuid() == os.geteuid() == uid and os.getgid() == os.getegid() == uid
            and os.getgroups() == [IPC_GROUP], f"{role} does not have the expected kernel credentials")
    results = {"uid": uid, "gid": os.getegid(), "groups": os.getgroups()}
    coordinator = root / "coordinator"
    key = coordinator / "authority.key"
    authority_db = coordinator / "authority.sqlite"
    witness = coordinator / "witness.sqlite"
    archive = root / "archive" / "archive.sqlite"
    endpoint = root / "ipc" / "archive.sock"
    pins = root / "pins"

    if role == "prepare":
        with key.open("xb") as destination:
            destination.write(secrets.token_bytes(32))
        authority = TemporalAuthority(authority_db, key.read_bytes(), create=True)
        generate_fixtures(coordinator / "sources")
        checkpoint = capture(coordinator / "sources", witness)
        observations = verify(witness, checkpoint)
        (coordinator / "checkpoint.json").write_text(json.dumps(asdict(checkpoint)), encoding="utf-8")
        return {**results, "session_id": authority.session_id, "verified_observations": len(observations)}

    if role in ("init", "retain"):
        if role == "init":
            store = ClosureArchive.create(archive, arguments[0])
            name = "genesis.json"
        else:
            store = ClosureArchive(archive)
            name = "latest.json"
        head = store.head()
        receipt = Receipt(**json.loads(arguments[0])) if role == "retain" else None
        if receipt is not None:
            require(receipt in store.current_chain(head)[-1].receipts, "archive omitted the issued receipt")
        with (pins / name).open("x", encoding="utf-8") as out:
            json.dump(asdict(head), out)
        (pins / name).chmod(0o444)
        read_write_probes(results, "authority_key", key)
        read_write_probes(results, "authority_db", authority_db)
        return {**results, "retained_head": asdict(head)}

    if role == "hold_aux":
        journal = arguments[0] == "journal"
        suffixes = ("-journal",) if journal else ("-wal", "-shm")
        with closing(sqlite3.connect(archive)) as db:
            mode = "delete" if journal else "wal"
            observed, = db.execute(f"PRAGMA journal_mode={mode}").fetchone()
            require(observed == mode, f"SQLite journal mode is {observed}, expected {mode}")
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE archive SET session_id = session_id || '.disposable-probe'")
            paths = [Path(str(archive) + suffix) for suffix in suffixes]
            print(json.dumps({**results, "sidecars": {path.name: permissions(path) for path in paths}}),
                  flush=True)
            sys.stdin.read(1)
            db.rollback()
            if not journal:
                db.execute("PRAGMA journal_mode=delete")
        return results

    if role == "probe_aux":
        for suffix in arguments:
            read_write_probes(results, f"archive{suffix}", Path(str(archive) + suffix))
        return results

    client = ArchiveClient(endpoint, custodian_uid=CUSTODIAN)
    name = "genesis.json" if role == "submit" else "latest.json"
    reference = ArchiveHead(**json.loads((pins / name).read_bytes()))
    if role == "third":
        require(client.head() == reference, "third identity could not reach the actual socket")
        candidate = Closure(reference.session_id, reference.tick + 1, "0" * 64,
                            "2030-01-01T00:00:00+00:00", (), reference.digest)
        try:
            client.append(candidate, expected=reference)
        except ArchiveServiceError as exc:
            require(exc.code == "unauthorized", f"unexpected third-UID result: {exc}")
        else:
            raise RuntimeError("third UID appended a closure")
        require(client.head() == reference, "third-party attempt changed the head")
        return {**results, "socket_read": True, "append": "unauthorized"}

    authority = TemporalAuthority(authority_db, key.read_bytes())
    checkpoint = Checkpoint.read(coordinator / "checkpoint.json")
    if role == "submit":
        anchored = AnchoredAuthority(authority, client)
        receipt = anchored.submit(checkpoint, expected=reference)
        require(anchored.verify_provisional(receipt, checkpoint, expected=reference), "receipt not provisional")
        closure = anchored.advance(expected=reference)
        return {**results, "receipt": asdict(receipt), "candidate_head": asdict(closure.reference())}

    receipt = Receipt(**json.loads(arguments[0]))
    require(client.verify_finalized(receipt, checkpoint, reference), "finalized verification failed")
    require(authority.authenticate(receipt, checkpoint), "key possession was not established")
    read_write_probes(results, "archive_db", archive)
    denied(results, "archive_delete", archive.unlink)
    denied(results, "archive_rename", lambda: archive.rename(coordinator / "taken.sqlite"))
    replacement = coordinator / "replacement"
    replacement.write_bytes(b"disposable replacement")
    denied(results, "archive_replace", lambda: replacement.replace(archive))
    denied(results, "socket_delete", endpoint.unlink)
    denied(results, "socket_replace", lambda: replacement.replace(endpoint))
    for name in APPLICATION:
        program = root / "code" / name
        denied(results, f"program_write_{name}", lambda: open_file(program, os.O_WRONLY))
        denied(results, f"program_replace_{name}", lambda: replacement.replace(program))
    denied(results, "retained_reference_write", lambda: open_file(pins / "latest.json", os.O_WRONLY))
    denied(results, "retained_reference_replace", lambda: replacement.replace(pins / "latest.json"))
    return {**results, "verified_finalized": True, "demonstrated_key_possession": True}


def mapped(path, ids):
    ranges = [tuple(map(int, line.split())) for line in path.read_text().splitlines()]
    return all(any(start <= identity < start + count for start, _, count in ranges) for identity in ids)


def prepare_tree(root):
    root.chmod(0o755)
    for name, mode, uid, gid in (
        ("archive", 0o700, CUSTODIAN, CUSTODIAN), ("ipc", 0o2750, CUSTODIAN, IPC_GROUP),
        ("coordinator", 0o700, COORDINATOR, COORDINATOR), ("pins", 0o755, CUSTODIAN, CUSTODIAN),
    ):
        path = root / name
        path.mkdir()
        os.chown(path, uid, gid)
        path.chmod(mode)
    code = root / "code"
    code.mkdir()
    for source in [SCRIPT, *(SCRIPT.parents[1] / name for name in APPLICATION)]:
        path = code / source.name
        shutil.copyfile(source, path)
        path.chmod(0o444)
    code.chmod(0o555)


def credentials(identity, cwd):
    return dict(user=identity, group=identity, extra_groups=[IPC_GROUP], umask=0o077,
                cwd=cwd, env={"PATH": os.defpath, "LANG": "C.UTF-8"})


@contextmanager
def background(command, identity, cwd):
    with subprocess.Popen(command, **credentials(identity, cwd), text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()


def exercise(root):
    code = root / "code"

    def command(role, *args):
        return [sys.executable, "-B", str(code / SCRIPT.name), "worker", role, str(root), *args]

    def run(role, identity, *args):
        completed = subprocess.run(command(role, *args), **credentials(identity, code),
                                   capture_output=True, text=True, timeout=15, check=False)
        require(completed.returncode == 0, f"{role} failed: {completed.stderr.strip()}")
        return json.loads(completed.stdout)

    report = {"prepare": run("prepare", COORDINATOR)}
    report["genesis_custody"] = run("init", CUSTODIAN, report["prepare"]["session_id"])
    endpoint = root / "ipc" / "archive.sock"
    archive = root / "archive" / "archive.sqlite"
    server = [sys.executable, "-B", str(code / "archive_service.py"), "serve", str(archive),
              str(endpoint), "--coordinator-uid", str(COORDINATOR)]
    with background(server, CUSTODIAN, code) as process:
        deadline = monotonic() + 5
        while True:
            if process.poll() is not None:
                raise RuntimeError(f"archive service failed: {process.stderr.read()}")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ready_socket:
                ready_socket.settimeout(1)
                status = ready_socket.connect_ex(str(endpoint))
                if status == 0:
                    break
                require(status in (errno.ENOENT, errno.ECONNREFUSED),
                        f"archive service readiness check failed: {errno.errorcode.get(status, status)}")
            require(monotonic() < deadline, "archive service did not become ready")
            sleep(0.02)
        report["submission"] = run("submit", COORDINATOR)
        receipt = json.dumps(report["submission"]["receipt"])
        report["latest_custody"] = run("retain", CUSTODIAN, receipt)
        require(report["latest_custody"]["retained_head"] == report["submission"]["candidate_head"],
                "custodian confirmed a different head")
        report["coordinator"] = run("verify", COORDINATOR, receipt)
        report["third"] = run("third", THIRD)
        paths = (archive.parent, archive, endpoint.parent, endpoint, code,
                 *(code / name for name in APPLICATION),
                 root / "coordinator", root / "coordinator" / "authority.key",
                 root / "coordinator" / "authority.sqlite",
                 root / "pins", root / "pins" / "latest.json")
        report["permissions"] = {str(path.relative_to(root)): permissions(path) for path in paths}
    for mode, suffixes in (("journal", ("-journal",)), ("wal", ("-wal", "-shm"))):
        with background(command("hold_aux", mode), CUSTODIAN, code) as process:
            ready, _, _ = select.select([process.stdout], [], [], 5)
            require(ready, f"SQLite did not create {mode} sidecars")
            line = process.stdout.readline()
            if not line:
                raise RuntimeError(f"{mode} setup exited: {process.stderr.read()}")
            sidecars = json.loads(line)
            report[mode] = {**sidecars, "coordinator": run("probe_aux", COORDINATOR, *suffixes)}
            process.stdin.write("x")
            process.stdin.flush()
            require(process.wait(timeout=5) == 0, f"{mode} cleanup failed")
    return report


def main():
    if len(sys.argv) > 3 and sys.argv[1] == "worker":
        print(json.dumps(worker(sys.argv[2], Path(sys.argv[3]), sys.argv[4:])))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-linux", action="store_true",
                        help="confirm this is a disposable Linux environment you administer")
    args = parser.parse_args()
    if not args.disposable_linux or not sys.platform.startswith("linux") or os.geteuid() != 0:
        parser.error("run only as root inside a disposable Linux environment with --disposable-linux")
    if not (mapped(Path("/proc/self/uid_map"), (CUSTODIAN, COORDINATOR, THIRD))
            and mapped(Path("/proc/self/gid_map"), (CUSTODIAN, COORDINATOR, THIRD, IPC_GROUP))):
        parser.error("disposable environment does not map the three UIDs and required GIDs")
    with TemporaryDirectory(prefix="iw-custody-", dir="/tmp") as directory:
        root = Path(directory)
        prepare_tree(root)
        print(json.dumps(exercise(root), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
