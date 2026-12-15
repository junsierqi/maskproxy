"""Version-only original-core startup foundation; never a generic VPN launch API."""

import hashlib
import os
import secrets

from .core_startup_journal import CoreStartupJournal, canonical, fail
from .key_process import clean_environment, defer_worker_interrupt
from .vpn_process import single_threaded
from .vpn_process_windows import NativeWindowsProcess, ResumeReceipt
from .vpn_runtime import ApprovedRuntime
from .windows_message_pipe import MessagePipe

_OWNERS = set()  # Bounded one original coordinator survives remapped consumer errors.


class CoreStartup:
    def __init__(self, runtime_root, journal):
        if (
            os.name != "nt"
            or not single_threaded()
            or _OWNERS
            or type(journal) is not CoreStartupJournal
        ):
            fail()
        self.closed = self.closing = self.attempted = False
        self.runtime = self.channel = self.child = self.identity = self.entry = None
        self.journal = journal
        _OWNERS.add(self)
        try:
            with defer_worker_interrupt():
                self.runtime = ApprovedRuntime(runtime_root)
                self.channel = MessagePipe(for_child=True)
                command = (
                    str(self.runtime.executable),
                    "--msg-channel",
                    self.channel.child_handle_argument,
                    "--version",
                )
                self.entry = journal.begin(
                    dict(
                        version=self.runtime.version,
                        sha256=self.runtime.sha256,
                        executable=str(self.runtime.executable),
                    ),
                    hashlib.sha256(canonical(command)).hexdigest(),
                    secrets.token_hex(16),
                )
                self.child = NativeWindowsProcess(
                    command,
                    clean_environment(),
                    message_pipe=self.channel,
                    start_suspended=True,
                )
                self.runtime.retain_windows_child(self.child, self.channel)
                self.identity = self.child.observe_identity(self.runtime.executable)
                self.entry = journal.advance(self.entry, child=self.identity.as_record())
        except BaseException as error:
            # Constructors retain exact partially acquired resources on these attributes.
            if self.child is None:
                self.child = getattr(error, "cleanup_owner", None)
            if self.channel is None:
                self.channel = getattr(error, "pipe_owner", None)
            if self.runtime is None:
                self.runtime = getattr(error, "runtime_owner", None)
            try:
                self.close()
            except BaseException:
                error.add_note("Original startup cleanup remains unconfirmed.")
            self._raise(error)

    def _raise(self, error):
        if not self.closed:
            error.startup_owner = self
        raise error

    def resume(self):
        if (
            self.closed
            or self.closing
            or self.attempted
            or not single_threaded()
            or self not in _OWNERS
            or self.entry.revision != 1
            or str(self.runtime.executable) != self.identity.executable
            or self.child.message_pipe is not self.channel
        ):
            fail()
        self.attempted = True  # Commit uncertainty is terminal for this original coordinator.
        receipt, primary = None, None
        try:
            self.entry = self.journal.advance(self.entry)  # FULL commit before any resume call.
            try:
                receipt = self.child.resume(self.identity)
            except BaseException as error:
                primary = error
            report = dict(
                attempted=self.child.resume_attempted,
                result=self.child.resume_result,
                error=self.child.resume_error,
                receipt=(
                    type(receipt) is ResumeReceipt
                    and receipt.identity == self.identity
                    and receipt.previous_count == 1
                ),
            )
            try:
                self.entry = self.journal.advance(self.entry, report=report)
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    primary.add_note("Original startup result commit remains unconfirmed.")
            if primary is not None:
                raise primary
            if not report["receipt"]:
                fail()
            return self.entry
        except BaseException as error:
            self._raise(error)

    def poll(self):
        if self.closed or self.closing or not single_threaded():
            fail()
        return self.child.poll()

    def close(self):
        if self.closed:
            return
        if not single_threaded():
            fail()
        self.closing = True
        try:
            with defer_worker_interrupt():
                for owned in (self.child, self.channel, self.runtime):
                    if owned is not None and not owned.closed:
                        owned.close()
                        if not owned.closed:
                            fail()
                self.closed = True
                _OWNERS.discard(self)
        except BaseException as error:
            self._raise(error)
