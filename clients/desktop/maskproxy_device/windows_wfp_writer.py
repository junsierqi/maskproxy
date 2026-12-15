"""Dedicated durable empty WFP writer; approved bounded caller context required."""

import json
import os
import threading
from dataclasses import dataclass

from . import windows_wfp_sublayer as sublayer
from .errors import ClientError
from .key_process import defer_worker_interrupt
from .windows_wfp_history import WfpHistory
from .windows_wfp_journal import WfpEntry, WfpJournal
from .windows_wfp_session import WfpSession, _identity

_OWNERS = {}
_LOCK = threading.RLock()


def fail():
    raise ClientError(
        "windows_wfp_writer_unavailable", "The original durable filtering writer is unavailable."
    ) from None


@dataclass(slots=True)
class _Binding:
    retained: bool = False
    owner: object = None
    journal: object = None
    intent: bytes | None = None
    entry: WfpEntry | None = None
    engine_key: str | None = None


class DurableWfpSublayer:
    """One internally prepared object, exact durable history, and original cleanup.

    Saved entries are data only. Neither another process nor another instance
    can adopt them for native execution/cleanup. Exact data commit replay on this
    original instance never repeats Add or an uncertain native close. This class
    has no worker/runtime approval, filters or traffic decisions.
    """

    def __init__(self, directory, *, retained=False):
        if (
            type(self) is not DurableWfpSublayer
            or type(retained) is not bool
            or hasattr(self, "closed")
            or os.name != "nt"
            or threading.current_thread() is not threading.main_thread()
        ):
            fail()
        with _LOCK:
            if _OWNERS:
                fail()
            self.closed = self.ready = self.resources_retired = self.durable_closed = False
            self.engine_close_confirmed = False
            self._pid, self._thread = os.getpid(), threading.current_thread()
            self._resource_failure = self._failure = None
            self._retired = None
            binding = _Binding(retained=retained)
            _OWNERS[self] = binding
            try:
                with defer_worker_interrupt():
                    self._identity = _identity()
                    if retained:
                        binding.journal = WfpHistory.open(directory, create=True)
                        if type(binding.journal) is not WfpHistory:
                            fail()
                    owner = sublayer.DynamicWfpSublayer.__new__(sublayer.DynamicWfpSublayer)
                    binding.owner = owner
                    owner.__init__()
                    binding.intent = owner.intent
                    if not retained:
                        binding.journal = WfpJournal.open(directory, create=True)
                    binding.entry = binding.journal.begin(binding.intent)
                    if binding.entry.value()["phase"] != "calling":
                        fail()
                    # Only this exact original instance can reach the single native Add.
                    owner.add()
                    original = sublayer._OWNERS.get(owner)
                    if (
                        type(original) is not tuple
                        or len(original) != 2
                        or type(original[1]) is not WfpSession
                        or original[1]._phase != "ready"
                        or owner._phase != "ready"
                    ):
                        fail()
                    binding.engine_key = bytes(original[1]._session.sessionKey).hex()
                    binding.entry = binding.journal.applied(binding.entry, binding.engine_key)
                    if binding.entry.value()["phase"] != "active":
                        fail()
                    self.ready = True  # The exact Add report is already committed.
            except BaseException as error:
                if self._resource_failure is None:
                    self._resource_failure = error
                try:
                    self.close()
                except BaseException as cleanup:
                    error.cleanup_error = cleanup
                    error.add_note(
                        "Original writer cleanup or durable completion remains uncertain."
                    )
                self._raise(error)

    def _caller(self):
        if (
            os.getpid() != self._pid
            or threading.current_thread() is not self._thread
            or _identity() != self._identity
        ):
            fail()

    def _binding(self):
        self._caller()
        binding = _OWNERS.get(self)
        if type(binding) is not _Binding:
            fail()
        return binding

    def _raise(self, error):
        if not self.closed and self._resource_failure is None:
            self._resource_failure = error
        self._failure = error
        error.wfp_writer_owner = self
        error.wfp_writer_retired = self.resources_retired
        error.wfp_writer_durable_closed = self.durable_closed
        raise error

    @property
    def key_le_hex(self):
        self._caller()
        binding = self._retired if self.closed else self._binding()
        if binding is None or binding.intent is None:
            fail()
        return json.loads(binding.intent)["key"]  # Observation, never cleanup authority.

    @property
    def entry(self):
        self._caller()
        binding = self._retired if self.closed else self._binding()
        if binding is None:
            fail()
        return binding.entry

    def close(self):
        with _LOCK:
            self._caller()
            if self.closed:
                return
            binding = self._binding()
            self.ready = False
            primary = None
            try:
                if type(binding.retained) is not bool:
                    fail()
                expected = WfpHistory if binding.retained else WfpJournal
                if type(binding.journal) is not expected or binding.intent is None:
                    fail()
                # Only cached immutable data from this original may be replayed.
                if binding.entry is None:
                    binding.entry = binding.journal.begin(binding.intent)
                if binding.engine_key is not None:
                    binding.entry = binding.journal.applied(binding.entry, binding.engine_key)
                binding.entry = binding.journal.closing(binding.entry)
            except BaseException as error:
                primary = error
                if self._resource_failure is None:
                    self._resource_failure = error
            try:
                owner = binding.owner
                if type(owner) is not sublayer.DynamicWfpSublayer:
                    fail()
                with defer_worker_interrupt():
                    # Storage failure cannot leave the original dynamic context live.
                    # This is original handle retirement, not deletion by a saved key.
                    owner.close()
                    if owner.closed is not True or type(owner.engine_close_confirmed) is not bool:
                        fail()
                    self.resources_retired = True
                    self.engine_close_confirmed = owner.engine_close_confirmed
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    primary.cleanup_error = error
            if primary is not None:
                self._raise(primary)
            try:
                with defer_worker_interrupt():
                    binding.entry = binding.journal.closed(
                        binding.entry, engine_close_confirmed=self.engine_close_confirmed
                    )
                    if binding.entry.value()["phase"] != "closed":
                        fail()
                    self.durable_closed = self.closed = True
                    self._retired = binding
                    del _OWNERS[self]
            except BaseException as error:
                self._raise(error)
