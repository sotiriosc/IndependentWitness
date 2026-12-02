from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from archive_service import (
    ArchiveClient, ArchiveServiceError, IO_TIMEOUT, LENGTH, MAX_REQUEST, MAX_RESPONSE, receive,
)
from independent_witness import Checkpoint, canonical_json
from state_anchor import AnchorError, AnchoredAuthority, Closure, ClosureArchive, GENESIS
from temporal_reference import TemporalAuthority


SCRIPT = Path(__file__).resolve().parents[1] / "archive_service.py"


class ArchiveServiceTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        private = self.root / "custody"
        private.mkdir(mode=0o700)
        self.archive_path = private / "archive.sqlite"
        self.socket = self.root / "archive.sock"
        self.authority_path = self.root / "authority.sqlite"
        self.key = b"test" * 8
        self.authority = TemporalAuthority(self.authority_path, self.key, create=True)
        archive = ClosureArchive.create(self.archive_path, self.authority.session_id)
        self.genesis = archive.head()
        self.checkpoint = Checkpoint(1, 300, "a" * 64)
        self.other = replace(self.checkpoint, final_digest="b" * 64)
        self.client = ArchiveClient(self.socket, custodian_uid=os.getuid())
        self.coordinator = AnchoredAuthority(self.authority, self.client)
        self.service = None
        self.addCleanup(self.stop_service)

    def server_command(self, coordinator_uid):
        return [sys.executable, str(SCRIPT), "serve", str(self.archive_path), str(self.socket),
                "--coordinator-uid", str(coordinator_uid)]

    def start_service(self, coordinator_uid=None):
        if coordinator_uid is None:
            coordinator_uid = os.getuid()
        self.service = subprocess.Popen(self.server_command(coordinator_uid), stdout=subprocess.DEVNULL,
                                        stderr=subprocess.PIPE, text=True)
        deadline = monotonic() + 5
        while monotonic() < deadline:
            if self.service.poll() is not None:
                self.fail(self.service.stderr.read())
            if self.socket.is_socket():
                try:
                    self.client.head()
                except ArchiveServiceError as exc:
                    if exc.code != "unavailable":
                        raise
                else:
                    return
            sleep(0.01)
        self.fail("archive service did not become ready")

    def stop_service(self):
        if self.service is not None:
            if self.service.poll() is None:
                self.service.terminate()
            try:
                self.service.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                self.service.kill()
                self.service.communicate()
            finally:
                self.service = None

    def raw_request(self, payload, *, length=None):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(3)
            connection.connect(str(self.socket))
            connection.sendall(LENGTH.pack(len(payload) if length is None else length) + payload)
            return receive(connection, MAX_RESPONSE, monotonic() + 3)

    def wire(self, op, **args):
        return canonical_json({"version": 1, "op": op, "args": args})

    def empty_closure(self):
        state = self.authority.state()
        return Closure(state.session_id, state.tick, state.grid_fingerprint, state.timestamp, (), GENESIS)

    def finalize(self):
        receipt = self.coordinator.submit(self.checkpoint, expected=self.genesis)
        closure = self.coordinator.advance(expected=self.genesis)
        return receipt, closure

    def fake_response(self, payload, operation, *, length=None):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(self.socket))
            listener.listen()

            def reply():
                connection, _ = listener.accept()
                with connection:
                    receive(connection, MAX_REQUEST, monotonic() + 3)
                    connection.sendall(LENGTH.pack(len(payload) if length is None else length) + payload)

            try:
                with ThreadPoolExecutor(max_workers=1) as executor:
                    response = executor.submit(reply)
                    try:
                        operation()
                    finally:
                        response.result(timeout=4)
            finally:
                self.socket.unlink()

    def test_process_and_coordinator_use_existing_closure_format_without_archive_file_access(self):
        self.start_service()
        self.assertNotEqual(self.service.pid, os.getpid())
        self.assertEqual(stat.S_IMODE(self.socket.stat().st_mode), 0o660)
        self.assertEqual(stat.S_IMODE(self.archive_path.stat().st_mode), 0o600)
        connect = sqlite3.connect

        def reject_archive_path(path, *args, **kwargs):
            if str(self.archive_path) in str(path):
                raise AssertionError("direct archive access")
            return connect(path, *args, **kwargs)

        with patch("sqlite3.connect", side_effect=reject_archive_path):
            self.assertEqual(self.client.head(), self.genesis)
            self.assertEqual(self.client.current_chain(self.genesis), ())
            receipt, closure = self.finalize()
            reference = closure.reference()
            self.assertEqual(self.client.current_chain(reference), (closure,))
            self.assertTrue(self.client.verify_finalized(receipt, self.checkpoint, reference))
            self.assertFalse(self.client.verify_finalized(receipt, self.other, reference))
        self.coordinator.advance(expected=reference)
        self.assertTrue(self.client.verify_finalized(receipt, self.checkpoint, reference))
        with self.assertRaisesRegex(ArchiveServiceError, "rejected"):
            self.client.current_chain(reference)

    def test_stale_invalid_and_conflicting_appends_are_rejected_by_server(self):
        self.start_service()
        closure = self.empty_closure()
        head = self.client.append(closure, expected=self.genesis)
        for candidate, expected in (
            (closure, self.genesis),
            (replace(closure, timestamp="competing closure"), self.genesis),
            (replace(closure, tick=3, previous_digest=head.digest), head),
            (replace(closure, tick=2), head),
        ):
            with self.subTest(candidate=candidate):
                response = self.raw_request(self.wire(
                    "append", closure=json.loads(candidate.payload()), expected=asdict(expected)
                ))
                self.assertEqual(response, {"version": 1, "ok": False, "error": "rejected"})
        self.assertEqual(self.client.current_chain(head), (closure,))

    def test_real_peer_credentials_reject_append_from_unlisted_uid(self):
        different_uid = 65534 if os.getuid() != 65534 else 1
        self.start_service(coordinator_uid=different_uid)
        self.assertEqual(self.client.head(), self.genesis)
        with self.assertRaisesRegex(ArchiveServiceError, "unauthorized"):
            self.client.append(self.empty_closure(), expected=self.genesis)
        self.assertEqual(self.client.head(), self.genesis)

    def test_client_rejects_unexpected_service_peer(self):
        self.start_service()
        other_uid = 65534 if os.getuid() != 65534 else 1
        wrong_client = ArchiveClient(self.socket, custodian_uid=other_uid)
        with self.assertRaisesRegex(ArchiveServiceError, "unexpected_peer"):
            wrong_client.head()
        self.assertEqual(self.client.head(), self.genesis)

    def test_modification_deletion_reset_and_unknown_fields_are_rejected(self):
        self.start_service()
        _, closure = self.finalize()
        for payload in (
            self.wire("delete", tick=1), self.wire("update", tick=1), self.wire("reset"),
            self.wire("sql", query="SELECT 1"), self.wire("head", path="/tmp/another.sqlite"),
        ):
            self.assertEqual(self.raw_request(payload)["error"], "invalid_request")
        self.assertEqual(self.client.current_chain(closure.reference()), (closure,))

    def test_malformed_and_oversized_requests_leave_service_usable(self):
        self.start_service()
        for malformed in (
            b"{", b"\xff", b"[]", b'{"version":1,"version":1,"op":"head","args":{}}',
            b'{"version":true,"op":"head","args":{}}', b'{"version":1,"op":"head","args":NaN}',
            b"[" * 1500 + b"]" * 1500,
        ):
            with self.subTest(malformed=malformed[:40]):
                self.assertEqual(self.raw_request(malformed)["error"], "invalid_request")
        self.assertEqual(self.raw_request(b"", length=MAX_REQUEST + 1)["error"], "invalid_request")
        self.assertEqual(self.raw_request(b"", length=0)["error"], "invalid_request")
        self.assertEqual(self.client.head(), self.genesis)

    def test_incomplete_connection_times_out_and_releases_service(self):
        self.start_service()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stalled:
            stalled.settimeout(IO_TIMEOUT + 2)
            stalled.connect(str(self.socket))
            stalled.sendall(LENGTH.pack(100) + b"{")
            self.assertEqual(stalled.recv(1), b"")
        self.assertEqual(self.client.head(), self.genesis)

    def test_client_rejects_malformed_and_oversized_responses(self):
        for payload, size in (
            (b"{", None),
            (b"", MAX_RESPONSE + 1),
            (canonical_json({"version": 1, "ok": 1, "result": asdict(self.genesis)}), None),
        ):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ArchiveServiceError, "malformed_response"):
                    self.fake_response(payload, self.client.head, length=size)

    def test_client_checks_chain_against_pinned_digest_and_verifies_membership_locally(self):
        closure = self.empty_closure()
        substituted = replace(closure, timestamp="other timestamp")
        payload = canonical_json({"version": 1, "ok": True,
                                  "result": [json.loads(substituted.payload())]})
        with self.assertRaisesRegex(ArchiveServiceError, "malformed_response"):
            self.fake_response(payload, lambda: self.client.current_chain(closure.reference()))
        receipt = self.authority.submit(self.checkpoint)
        payload = canonical_json({"version": 1, "ok": True, "result": {
            "member": True, "chain": [json.loads(closure.payload())],
        }})
        with self.assertRaisesRegex(ArchiveServiceError, "malformed_response"):
            self.fake_response(
                payload, lambda: self.client.verify_finalized(receipt, self.checkpoint, closure.reference())
            )

    def test_malformed_append_acknowledgement_is_rejected(self):
        closure = self.empty_closure()
        payload = canonical_json({"version": 1, "ok": True, "result": asdict(self.genesis)})
        with self.assertRaisesRegex(ArchiveServiceError, "malformed_response"):
            self.fake_response(payload, lambda: self.client.append(closure, expected=self.genesis))

    def test_restart_retains_finalized_state_and_detects_authority_rollback(self):
        self.start_service()
        backup = self.root / "authority-before.sqlite"
        shutil.copyfile(self.authority_path, backup)
        receipt, closure = self.finalize()
        trusted = closure.reference()
        self.stop_service()
        self.assertFalse(self.socket.exists())
        for operation in (
            lambda: self.coordinator.submit(self.other, expected=trusted),
            lambda: self.coordinator.advance(expected=trusted),
        ):
            with self.assertRaisesRegex(ArchiveServiceError, "unavailable"):
                operation()
        shutil.copyfile(backup, self.authority_path)
        self.start_service()
        self.assertTrue(self.client.verify_finalized(receipt, self.checkpoint, trusted))
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.submit(self.other, expected=trusted)
        with self.assertRaisesRegex(ArchiveServiceError, "rejected"):
            self.coordinator.submit(self.other, expected=self.genesis)

    def test_interruption_after_archive_commit_keeps_tick_finalized(self):
        self.start_service()
        receipt = self.coordinator.submit(self.checkpoint, expected=self.genesis)
        append = self.client.append

        def lose_acknowledgement(closure, *, expected):
            append(closure, expected=expected)
            self.stop_service()
            raise ArchiveServiceError("unavailable")

        with patch.object(self.client, "append", side_effect=lose_acknowledgement):
            with self.assertRaisesRegex(ArchiveServiceError, "unavailable"):
                self.coordinator.advance(expected=self.genesis)
        self.assertEqual(self.authority.state().tick, 1)
        self.start_service()
        # Simulate the custodian inspecting and independently handing off the committed reference.
        trusted = ClosureArchive(self.archive_path).head()
        self.assertTrue(self.client.verify_finalized(receipt, self.checkpoint, trusted))
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.submit(self.other, expected=trusted)
        with self.assertRaisesRegex(AnchorError, "disagree on progression"):
            self.coordinator.advance(expected=trusted)

    def test_service_refuses_nonprivate_archive_storage(self):
        self.archive_path.chmod(0o640)
        result = subprocess.run(self.server_command(os.getuid()), capture_output=True, text=True,
                                timeout=4, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("must be private", result.stderr)
        self.assertFalse(self.socket.exists())

    def test_custodian_init_cli_creates_archive_without_resetting_existing_path(self):
        path = self.archive_path.with_name("new.sqlite")
        command = [sys.executable, str(SCRIPT), "init", str(path), self.authority.session_id]
        first = subprocess.run(command, capture_output=True, text=True, timeout=4, check=False)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(json.loads(first.stdout), asdict(self.genesis))
        before = path.read_bytes()
        second = subprocess.run(command, capture_output=True, text=True, timeout=4, check=False)
        self.assertEqual(second.returncode, 1)
        self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
