"""Serve the closure archive over a bounded local Unix socket."""

import argparse
from contextlib import suppress
from dataclasses import asdict
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import stat
import struct
import sys
from time import monotonic

from independent_witness import Checkpoint, canonical_json, unique_object
from state_anchor import (
    AnchorError, ArchiveHead, Closure, ClosureArchive, GENESIS, finalized_membership, is_digest,
)
from temporal_reference import PROTOCOL_VERSION, Receipt, valid_tick


WIRE_VERSION = 1
MAX_REQUEST = 256 * 1024
MAX_RESPONSE = 4 * 1024 * 1024
IO_TIMEOUT = 2.0
LENGTH = struct.Struct("!I")
CREDENTIALS = struct.Struct("iII")
REMOTE_ERRORS = {"invalid_request", "unauthorized", "rejected", "unavailable", "response_too_large"}


class ArchiveServiceError(AnchorError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(f"archive service: {code}")


def fields(value, *names) -> dict:
    if not isinstance(value, dict) or value.keys() != set(names):
        raise ValueError("unexpected JSON object fields")
    return value


def invalid_constant(_):
    raise ValueError("nonfinite JSON value")


def decode_head(value) -> ArchiveHead:
    return ArchiveHead(**fields(value, "session_id", "tick", "digest"))


def decode_receipt(value) -> Receipt:
    receipt = Receipt(**fields(value, "protocol_version", "session_id", "tick", "grid_fingerprint",
                               "checkpoint_commitment", "tag"))
    if (
        type(receipt.protocol_version) is not int or receipt.protocol_version != PROTOCOL_VERSION
        or not isinstance(receipt.session_id, str) or not receipt.session_id
        or not valid_tick(receipt.tick)
        or not all(map(is_digest, (receipt.grid_fingerprint, receipt.checkpoint_commitment, receipt.tag)))
    ):
        raise ValueError("invalid receipt")
    return receipt


def decode_closure(value) -> Closure:
    return Closure.read(canonical_json(value))


def encode_chain(chain: tuple[Closure, ...]) -> list[dict]:
    return [json.loads(closure.payload()) for closure in chain]


def decode_chain(value, reference: ArchiveHead) -> tuple[Closure, ...]:
    if not isinstance(value, list) or len(value) != reference.tick:
        raise ValueError("archive chain length differs from supplied reference")
    chain = []
    head = ArchiveHead(reference.session_id, 0, GENESIS)
    for item in value:
        closure = decode_closure(item)
        if (closure.session_id != head.session_id or closure.tick != head.tick + 1
                or closure.previous_digest != head.digest):
            raise ValueError("invalid archive chain link")
        head = closure.reference()
        chain.append(closure)
    if head != reference:
        raise ValueError("archive chain digest differs from supplied reference")
    return tuple(chain)


def peer_uid(connection: socket.socket) -> int:
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, CREDENTIALS.size)
    return CREDENTIALS.unpack(credentials)[1]


def remaining(deadline: float) -> float:
    seconds = deadline - monotonic()
    if seconds <= 0:
        raise TimeoutError("archive socket I/O deadline expired")
    return seconds


def read_bytes(connection: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        connection.settimeout(remaining(deadline))
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise ValueError("truncated archive socket frame")
        data.extend(chunk)
    return bytes(data)


def receive(connection: socket.socket, limit: int, deadline: float):
    size, = LENGTH.unpack(read_bytes(connection, LENGTH.size, deadline))
    if not 1 <= size <= limit:
        raise ValueError("invalid archive socket frame length")
    payload = read_bytes(connection, size, deadline)
    return json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=invalid_constant)


def send(connection: socket.socket, payload: bytes, deadline: float) -> None:
    connection.settimeout(remaining(deadline))
    connection.sendall(LENGTH.pack(len(payload)) + payload)


def dispatch(archive: ClosureArchive, request, uid: int, coordinator_uid: int):
    fields(request, "version", "op", "args")
    if type(request["version"]) is not int or request["version"] != WIRE_VERSION:
        raise ValueError("unsupported wire version")
    op, args = request["op"], request["args"]
    if op == "head":
        fields(args)
        return asdict(archive.head())
    if op == "chain":
        fields(args, "expected")
        return encode_chain(archive.current_chain(decode_head(args["expected"])))
    if op == "append":
        if uid != coordinator_uid:
            raise ArchiveServiceError("unauthorized")
        fields(args, "expected", "closure")
        expected = decode_head(args["expected"])
        closure = decode_closure(args["closure"])
        return asdict(archive.append(closure, expected=expected))
    if op == "verify":
        fields(args, "reference", "receipt", "checkpoint")
        reference = decode_head(args["reference"])
        receipt = decode_receipt(args["receipt"])
        checkpoint = Checkpoint(**fields(args["checkpoint"], "version", "entry_count", "final_digest"))
        chain = archive.pinned_chain(reference)
        return {"member": finalized_membership(chain, receipt, checkpoint), "chain": encode_chain(chain)}
    raise ValueError("unsupported archive operation")


def handle(connection: socket.socket, archive: ClosureArchive, coordinator_uid: int) -> None:
    deadline = monotonic() + IO_TIMEOUT
    try:
        request = receive(connection, MAX_REQUEST, deadline)
        result = dispatch(archive, request, peer_uid(connection), coordinator_uid)
        payload = canonical_json({"version": WIRE_VERSION, "ok": True, "result": result})
        if len(payload) > MAX_RESPONSE:
            raise ArchiveServiceError("response_too_large")
    except ArchiveServiceError as exc:
        code = exc.code
    except AnchorError:
        code = "rejected"
    except (ValueError, RecursionError):
        code = "invalid_request"
    except (OSError, sqlite3.Error):
        code = "unavailable"
    else:
        with suppress(OSError):
            send(connection, payload, deadline)
        return
    with suppress(OSError):
        send(connection, canonical_json({"version": WIRE_VERSION, "ok": False, "error": code}), deadline)


def serve(archive: ClosureArchive, endpoint: Path, coordinator_uid: int) -> None:
    archive_directory = archive.path.parent.stat()
    database = archive.path.lstat()
    endpoint = endpoint.parent.resolve(strict=True) / endpoint.name
    endpoint_directory = endpoint.parent.stat()
    uid = os.geteuid()
    if (archive_directory.st_uid != uid or archive_directory.st_mode & 0o077
            or database.st_uid != uid or database.st_mode & 0o077 or not stat.S_ISREG(database.st_mode)):
        raise ValueError("archive database and its parent must be private and custodian-owned")
    if endpoint_directory.st_uid != uid or endpoint_directory.st_mode & 0o022:
        raise ValueError("socket parent must be custodian-owned and protected against other writers")
    archive.head()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        previous_umask = os.umask(0o177)
        try:
            listener.bind(str(endpoint))
        finally:
            os.umask(previous_umask)
        identity = endpoint.lstat()
        try:
            endpoint.chmod(0o660)
            listener.listen(16)
            while True:
                connection, _ = listener.accept()
                with connection:
                    handle(connection, archive, coordinator_uid)
        finally:
            with suppress(FileNotFoundError):
                current = endpoint.lstat()
                if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                    endpoint.unlink()


class ArchiveClient:
    """Coordinator-compatible client. Trusted references always come from the caller."""

    def __init__(self, endpoint: Path, *, custodian_uid: int):
        self.endpoint = endpoint
        self.custodian_uid = custodian_uid

    def _call(self, op, decode, **args):
        payload = canonical_json({"version": WIRE_VERSION, "op": op, "args": args})
        if len(payload) > MAX_REQUEST:
            raise ArchiveServiceError("request_too_large")
        deadline = monotonic() + IO_TIMEOUT
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(remaining(deadline))
                connection.connect(str(self.endpoint))
                if peer_uid(connection) != self.custodian_uid:
                    raise ArchiveServiceError("unexpected_peer")
                send(connection, payload, deadline)
                response = receive(connection, MAX_RESPONSE, deadline)
            if not isinstance(response, dict):
                raise ValueError("response must be an object")
            if type(response.get("version")) is not int or response["version"] != WIRE_VERSION:
                raise ValueError("unsupported response version")
            if response.get("ok") is True:
                return decode(fields(response, "version", "ok", "result")["result"])
            if response.get("ok") is False:
                code = fields(response, "version", "ok", "error")["error"]
                if isinstance(code, str) and code in REMOTE_ERRORS:
                    raise ArchiveServiceError(code)
            raise ValueError("invalid archive response status")
        except OSError as exc:
            raise ArchiveServiceError("unavailable") from exc
        except ArchiveServiceError:
            raise
        except (ValueError, RecursionError) as exc:
            raise ArchiveServiceError("malformed_response") from exc

    def head(self) -> ArchiveHead:
        return self._call("head", decode_head)

    def current_chain(self, expected: ArchiveHead) -> tuple[Closure, ...]:
        return self._call("chain", lambda result: decode_chain(result, expected), expected=asdict(expected))

    def append(self, closure: Closure, *, expected: ArchiveHead) -> ArchiveHead:
        def check(result):
            observed = decode_head(result)
            if observed != closure.reference():
                raise ValueError("append acknowledgement differs from submitted closure")
            return observed

        if (closure.session_id != expected.session_id or closure.tick != expected.tick + 1
                or closure.previous_digest != expected.digest):
            raise ArchiveServiceError("rejected")
        return self._call("append", check, closure=json.loads(closure.payload()), expected=asdict(expected))

    def verify_finalized(self, receipt: Receipt, checkpoint: Checkpoint, reference: ArchiveHead) -> bool:
        def check(result):
            fields(result, "member", "chain")
            chain = decode_chain(result["chain"], reference)
            member = finalized_membership(chain, receipt, checkpoint)
            if result["member"] is not member:
                raise ValueError("membership response disagrees with authenticated chain")
            return member

        return self._call("verify", check, receipt=asdict(receipt), checkpoint=asdict(checkpoint),
                          reference=asdict(reference))


def uid_argument(value: str) -> int:
    uid = int(value)
    if not 0 <= uid < 2**32 - 1:
        raise argparse.ArgumentTypeError("expected a valid Linux UID")
    return uid


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("init", help="initialize custodian-owned archive storage")
    create.add_argument("archive", type=Path)
    create.add_argument("session_id")
    server = commands.add_parser("serve", help="serve an existing archive via a Unix socket")
    server.add_argument("archive", type=Path)
    server.add_argument("socket", type=Path)
    server.add_argument("--coordinator-uid", required=True, type=uid_argument)
    args = parser.parse_args()
    try:
        if args.command == "init":
            archive = ClosureArchive.create(args.archive, args.session_id)
            print(canonical_json(asdict(archive.head())).decode("utf-8"))
        else:
            signal.signal(signal.SIGTERM, interrupt)
            serve(ClosureArchive(args.archive), args.socket, args.coordinator_uid)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"archive service: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
