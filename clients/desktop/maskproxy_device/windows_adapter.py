"""Staged owned TAP resource, separate from VPN/controller integration."""

import hashlib
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path

from .adapter_journal import AdapterJournal
from .errors import ClientError
from .private_storage import present, private_directory, private_file
from .process_identity import ProcessReference, boot_changed, boot_identity, terminate_record
from .session_lock import SessionLock
from .transport import decode_json
from .vpn_process import GuardedProcess
from .windows_adapter_native import canonical_guid, valid_device, valid_driver


def fail(code):
    raise ClientError(
        code,
        {
            "adapter_closed": "The owned Windows adapter operation has stopped.",
            "adapter_result_invalid": "Windows adapter setup did not return a verified result.",
            "adapter_timeout": "Windows adapter setup exceeded its operation deadline.",
            "adapter_owner_alive": "The previous Windows adapter controller is still running.",
            "adapter_reboot_required": "Windows adapter recovery requires a verified host restart.",
            "adapter_recovery_required": "A prior owned Windows adapter needs explicit recovery.",
            "adapter_journal_conflict": "Windows adapter recovery state changed; reload it.",
            "adapter_driver_unavailable": "A supported existing TAP driver is required.",
        }[code],
    ) from None


class WindowsAdapter:
    @staticmethod
    def open_journal(directory):
        root = private_directory(directory)
        database_lock = hashlib.sha256(b"maskproxy-adapter-database-v1").hexdigest()
        with SessionLock(root, database_lock):
            path = root / AdapterJournal.filename
            return AdapterJournal(root, initialize=not present(path))

    def __init__(self, directory, identity, *, timeout=45, _worker_command=None):
        self.closed = self.closing = False
        self.intent = self.child = self.lock = self.pending_directory = None
        self.pending_inode = None
        self.journal = None
        self._mutator_receipts_valid = True
        if (
            not isinstance(identity, str)
            or re.fullmatch("[a-f0-9]{64}", identity) is None
            or type(timeout) not in (int, float)
            or not 0 < timeout <= 45
            or (os.name != "nt" and _worker_command is None)
        ):
            fail("adapter_driver_unavailable")
        self.identity, self.timeout, self.worker_command = identity, timeout, _worker_command
        self.root = private_directory(directory)
        try:
            self.journal = self.open_journal(self.root)
            lease = hashlib.sha256(b"maskproxy-adapter-lease-v1\0" + identity.encode()).hexdigest()
            self.lock = SessionLock(self.root, lease)
        except BaseException as error:
            if self.lock is not None:
                try:
                    self.lock.close()
                except BaseException:
                    error.adapter_owner = self
                    error.add_note("Owned adapter lease cleanup remains uncertain.")
            raise

    @property
    def guid(self):
        if self.closed or self.closing or self.intent is None or self.intent.phase != "created":
            fail("adapter_closed")
        return canonical_guid(self.intent.guid)

    @property
    def network_writers_retired(self):
        return (
            os.name == "nt"
            and self.closed is True
            and self._mutator_receipts_valid is True
            and self.intent is None
            and self.pending_directory is None
            and (self.child is None or self.child.closed is True)
        )

    def _retire_directory(self, nonce=None):
        path = self.pending_directory
        if path is None:
            if not nonce:
                return
            path = self.root / ("adapter-result-" + nonce)
            if not present(path):
                return
        path = private_directory(path)
        info = path.lstat()
        if self.pending_directory is not None and self.pending_inode != (info.st_dev, info.st_ino):
            fail("adapter_result_invalid")
        files = {item.name for item in path.iterdir()}
        if not files <= {"result.json"}:
            fail("adapter_result_invalid")
        if "result.json" in files:
            private_file(path / "result.json")
            (path / "result.json").unlink()
        path.rmdir()
        self.pending_directory = self.pending_inode = None

    def _stop_worker(self):
        if self.child is not None:
            self.child.close()
        if self.intent is not None and self.intent.worker is not None:
            if (
                self.child is None
                or self.child.pid != self.intent.worker["pid"]
                or not self.child.closed
            ):
                terminate_record(self.intent.worker)
        self._retire_directory(self.intent.nonce if self.intent is not None else None)

    def _refresh_owned(self):
        if self.intent is None:
            return
        current = self.journal.load(self.identity)
        if current is None or any(
            getattr(current, key) != getattr(self.intent, key)
            for key in ("token", "instance", "driver", "controller")
        ):
            fail("adapter_journal_conflict")
        # Cleanup may reconcile a lost successful journal reply under the same
        # exclusive lease. It never replays the old create/input operation.
        self.intent = current

    def _call(self, operation):
        self._stop_worker()
        mutating = operation in ("create", "remove")
        nonce = secrets.token_hex(16)
        if mutating:
            self.intent = self.journal.update(
                self.intent,
                phase="prepared" if operation == "create" else "retiring",
                operation=operation,
                nonce=nonce,
                worker=None,
            )
        path = private_directory(self.root / ("adapter-result-" + nonce), create=True)
        info = path.lstat()
        self.pending_directory, self.pending_inode = path, (info.st_dev, info.st_ino)
        request = dict(
            v=1,
            operation=operation,
            nonce=nonce,
            result_directory=str(path),
            instance=self.intent.instance if operation != "driver" else None,
            driver=self.intent.driver if operation == "create" else None,
            guid=self.intent.guid if operation == "remove" else None,
        )
        command = (
            self.worker_command(request)
            if self.worker_command is not None
            else [
                sys._base_executable,
                "-I",
                str(Path(__file__).with_name("windows_adapter_worker.py")),
            ]
        )
        primary_error = None
        mutating_started = False
        try:
            try:
                self.child = GuardedProcess(command)
            except BaseException as error:
                owner = getattr(error, "cleanup_owner", None)
                if owner is not None and isinstance(owner, GuardedProcess):
                    self.child = owner
                raise
            if mutating:
                self.intent = self.journal.attach(self.intent, self.child)
            # The worker cannot perform any native operation before this point.
            mutating_started = mutating
            self.child.write_input(json.dumps(request, ensure_ascii=True).encode("ascii"))
            deadline = time.monotonic() + self.timeout
            while (result := self.child.poll()) is None:
                if time.monotonic() >= deadline:
                    fail("adapter_timeout")
                time.sleep(0.01)
            self.child.close()
            if result != 0:
                fail("adapter_result_invalid")
            private_file(path / "result.json")
            try:
                with (path / "result.json").open("rb") as stream:
                    value = decode_json(stream.read(16385), limit=16384)
            except (ValueError, TypeError, UnicodeError):
                fail("adapter_result_invalid")
            if (
                set(value) != {"v", "nonce", "ok", "code", "data"}
                or type(value["v"]) is not int
                or value["v"] != 1
                or value["nonce"] != nonce
                or type(value["ok"]) is not bool
                or not isinstance(value["code"], str)
            ):
                fail("adapter_result_invalid")
            if not value["ok"]:
                if value["data"] is not None or value["code"] not in {
                    "adapter_native_failed",
                    "adapter_identity_changed",
                    "adapter_driver_unavailable",
                    "adapter_reboot_required",
                }:
                    fail("adapter_result_invalid")
                if value["code"] == "adapter_reboot_required" and self.intent is not None:
                    self.intent = self.journal.update(
                        self.intent, reboot_boot=self.intent.controller["boot"]
                    )
                raise ClientError(value["code"], "Windows adapter setup could not finish safely.")
            data = value["data"]
            if value["code"] or (
                not valid_driver(data)
                if operation == "driver"
                else not valid_device(data, self.intent.instance, complete=True)
                if operation == "create"
                else data is not None
                if operation == "remove"
                else data is not None and not valid_device(data, self.intent.instance)
            ):
                fail("adapter_result_invalid")
            return data
        except BaseException as error:
            primary_error = error
            raise
        finally:
            # A failed kill/wait remains owned; never drop the live reference or
            # clear its result/context and then start a deletion helper.
            try:
                if self.child is not None:
                    self.child.close()
                if self.child is None or self.child.closed:
                    self._retire_directory()
            except BaseException:
                if primary_error is None:
                    raise
                primary_error.add_note("Owned adapter command cleanup remains pending.")
                primary_error.adapter_owner = self
                if self.child is not None and not self.child.closed:
                    primary_error.cleanup_owner = self.child

            finally:
                if mutating_started:
                    good = False
                    if os.name == "nt" and primary_error is None and self.child is not None:
                        from .vpn_process_windows import normal_job_closed

                        good = self.child.closed is True and normal_job_closed(self.child.process)
                    # Sticky: a later successful remove cannot launder an
                    # uncertain earlier mutating worker into a normal receipt.
                    self._mutator_receipts_valid &= good

    def create(self, *, before_mutation=None):
        if self.closed or self.closing or self.intent is not None:
            fail("adapter_closed")
        if before_mutation is not None and not callable(before_mutation):
            fail("adapter_result_invalid")
        if self.journal.load(self.identity) is not None:
            fail("adapter_recovery_required")
        try:
            driver = self._call("driver")
            self.intent = self.journal.begin(self.identity, driver)
            if before_mutation is not None:
                before_mutation(self.intent)
            value = self._call("create")
            self.intent = self.journal.update(
                self.intent,
                guid=value["guid"],
                phase="created",
                operation="",
                nonce="",
                worker=None,
            )
            return self.guid
        except BaseException as error:
            try:
                self.close()
            except BaseException:
                error.add_note("Owned Windows adapter cleanup remains pending.")
            if not self.closed:
                error.adapter_owner = self
            raise

    def close(self):
        if self.closed:
            return
        self.closing = True
        try:
            self._refresh_owned()
            self._stop_worker()
            if self.intent is not None:
                if self.intent.reboot_boot and not boot_changed(
                    self.intent.reboot_boot, boot_identity()
                ):
                    fail("adapter_reboot_required")
                # Exact removal is idempotent only after the old helper is gone.
                self._call("remove")
                self.journal.finish(self.intent, self.child)
                self.intent = None
            if self.lock is not None:
                self.lock.close()
            self.closed = self.lock is None or self.lock.closed
        except BaseException as error:
            error.adapter_owner = self
            if self.child is not None and not self.child.closed:
                error.cleanup_owner = self.child
            raise

    def recover(self):
        if self.closed or self.closing or self.intent is not None:
            fail("adapter_closed")
        record = self.journal.load(self.identity)
        if record is None:
            self.close()
            return False
        if not boot_changed(record.controller["boot"], boot_identity()):
            with ProcessReference(record.controller["pid"]) as owner:
                if owner.identity is not None and (
                    owner.identity["boot"],
                    owner.identity["start"],
                ) == (record.controller["boot"], record.controller["start"]):
                    self.close()
                    fail("adapter_owner_alive")
        self.intent = record
        try:
            self._stop_worker()
            if record.reboot_boot and not boot_changed(record.reboot_boot, boot_identity()):
                fail("adapter_reboot_required")
            self.intent = self.journal.update(self.intent, _claim=True)
            self.close()
            return True
        except BaseException as error:
            error.adapter_owner = self
            raise
