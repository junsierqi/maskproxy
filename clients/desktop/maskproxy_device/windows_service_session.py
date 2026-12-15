"""Inactive terminal service owner; no launch, native effects or recovery authority."""

import os

from . import vpn_process
from .errors import ClientError
from .json_contract import decode_json
from .key_process import defer_worker_interrupt
from .windows_message_pipe import MessagePipe
from .windows_service_transcript import MAX_PAYLOAD, ServiceTranscript, _context, canonical

_OWNERS = set()  # One strong original owner survives remapped exceptions and GC.


def fail():
    raise ClientError(
        "windows_service_session_unavailable",
        "The original Windows service session cannot continue safely.",
    ) from None


class ServiceSession:
    def __init__(self, journal, channel, context):
        if (
            type(self) is not ServiceSession
            or os.name != "nt"
            or not vpn_process.single_threaded()
            or _OWNERS
            or type(journal) is not ServiceTranscript
            or type(channel) is not MessagePipe
            or getattr(channel, "_service_session_owner", None) is not None
            or getattr(channel, "_service_intake", None) is not None
            or getattr(channel, "_service_intake_uncertain", False)
        ):
            fail()
        _context(context)
        frozen = canonical(context)
        try:
            with defer_worker_interrupt():
                journal._original_channel(channel, context)
                self.closed = self.closing = self.attempted = False
                self.journal, self.channel = journal, channel
                self.child = channel._child_owner
                self.runtime = self.child._approved_runtime_owner
                self._context = frozen
                if _OWNERS:
                    fail()
                _OWNERS.add(self)
                channel._service_session_owner = self
        except BaseException as error:
            if self in _OWNERS:
                self._raise(error)
            raise

    def _raise(self, error):
        error.service_session_owner = self
        error.runtime_owner = self.runtime
        error.pipe_owner = self.channel
        error.service_retired = self.closed
        raise error

    def refuse(self, operation_id, *, timeout=5):
        if (
            self.closed
            or self.closing
            or self.attempted
            or self not in _OWNERS
            or self.channel._service_session_owner is not self
            or not vpn_process.single_threaded()
        ):
            try:
                fail()
            except ClientError as error:
                self._raise(error)
        primary = None
        try:
            with defer_worker_interrupt():
                self.attempted = True  # Commit one-use state before replaying interruption.
            self.journal.reject_next(
                self.channel,
                operation_id,
                decode_json(self._context, limit=MAX_PAYLOAD),
                timeout=timeout,
            )
        except BaseException as error:
            primary = error
        if primary is None:
            primary = ClientError(
                "windows_service_session_unavailable", "The original service refusal is uncertain."
            )
        try:
            self.close()
        except BaseException as cleanup:
            primary.cleanup_error = cleanup
            primary.add_note(
                "Original service session retired before cleanup interruption."
                if self.closed
                else "Original service session retirement remains unconfirmed."
            )
        self._raise(primary)

    def close(self):
        if self.closed:
            return
        try:
            if self not in _OWNERS or not vpn_process.single_threaded():
                fail()
            self.closing = True
            # A partial original close may clear one pending pointer only after
            # that original is confirmed closed. Never close a substituted target.
            for name, original in (
                ("_pending_child", self.child),
                ("_pending_channel", self.channel),
            ):
                pending = getattr(self.runtime, name)
                if pending is not original and (pending is not None or not original.closed):
                    fail()
            with defer_worker_interrupt():
                self.runtime.close()  # Existing child -> channel -> pins order/unknown policies.
                if not (self.child.closed and self.channel.closed and self.runtime.closed):
                    fail()
                self.closed = True
                _OWNERS.discard(self)
        except BaseException as error:
            self._raise(error)
