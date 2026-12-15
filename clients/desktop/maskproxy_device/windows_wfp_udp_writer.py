"""Durable original fixed UDP writer; approved bounded integration is separate."""

import json
import os
import threading
from dataclasses import dataclass

from . import windows_wfp_udp_filter as primitive
from .errors import ClientError
from .key_process import defer_worker_interrupt
from .windows_udp_filter_journal import (
    UdpEntry,
    UdpFilterJournal,
    _entry,
    canonical,
)
from .windows_wfp_session import _closed_engine_state, _identity
from .windows_wfp_udp_intent import UdpBlockCandidate

_OWNERS = {}
_LOCK = threading.RLock()


def fail():
    raise ClientError(
        "windows_wfp_udp_writer_unavailable",
        "The original durable UDP filtering writer is unavailable.",
    ) from None


@dataclass(slots=True)
class _Binding:
    owner: object = None
    native_binding: object = None
    engine: object = None
    identity: bytes | None = None
    intent: bytes | None = None
    journal: object = None
    entry: UdpEntry | None = None
    report: bytes | None = None
    begin_attempted: bool = False


class DurableUdpBlock:
    """Prepare and commit calling first; explicitly add after private control.

    Construction never calls Add. The fixed integrating worker can send this
    original intent/entry to its parent before accepting an Add acknowledgement.
    Input AppID/path/hash is data, not target/runtime approval or native authority.
    Native RPC/SQL deadlines, original core retirement and independent absence
    before parent target-pin release remain the supervisor's responsibility.
    """

    def __init__(self, directory, candidate, application_id):
        if (
            type(self) is not DurableUdpBlock
            or hasattr(self, "closed")
            or os.name != "nt"
            or threading.current_thread() is not threading.main_thread()
            or type(candidate) is not UdpBlockCandidate
            or type(application_id) is not bytes
            or not 1 <= len(application_id) <= 65536
        ):
            fail()
        candidate = UdpBlockCandidate.from_intent(candidate.intent)
        with _LOCK:
            if _OWNERS:
                fail()
            self.closed = self.ready = self.resources_retired = self.durable_closed = False
            self.engine_close_confirmed = self.never_started = False
            self._pid, self._thread = os.getpid(), threading.current_thread()
            self._phase = "preparing"
            self._identity_uncertain = self._add_attempted = self._owner_close_attempted = False
            self._first_error = self._failure = self._retired = None
            self._resource_errors = {}
            binding = _Binding()
            try:
                with defer_worker_interrupt():
                    _OWNERS[self] = binding
                    owner = primitive.DynamicUdpBlock.__new__(primitive.DynamicUdpBlock)
                    binding.owner = owner  # Never reconstruct/adopt from an exception.
                    try:
                        owner.__init__(candidate, application_id)
                    finally:
                        original = primitive._OWNERS.get(owner)
                        if type(original) is primitive._Binding:
                            binding.native_binding = original
                            binding.identity = original.identity
                    binding.intent = owner.intent
                    self._phase = "journal-open"
                    binding.journal = UdpFilterJournal.open(directory, create=True)
                    self._phase = "begin"
                    binding.begin_attempted = True
                    binding.entry = binding.journal.begin(binding.intent)
                    self._checked_entry(binding)
                    if binding.entry.revision != 0 or binding.entry.value()["phase"] != "calling":
                        fail()  # Exact old data replay does not authorize a new native Add.
                    self._phase = "prepared"
            except BaseException as error:
                self._remember(error)
                self._cleanup_error(error)

    def _caller(self):
        if (
            type(self) is not DurableUdpBlock
            or os.getpid() != self._pid
            or threading.current_thread() is not self._thread
        ):
            fail()

    def _check_identity(self, binding):
        if self._identity_uncertain or type(binding.identity) is not bytes:
            fail()
        try:
            if _identity() != binding.identity:
                fail()
        except BaseException as error:
            self._identity_uncertain = True
            self._phase = "identity-uncertain"
            self._raise(error)

    def _binding(self):
        self._caller()
        binding = _OWNERS.get(self)
        if type(binding) is not _Binding:
            fail()
        self._check_identity(binding)
        return binding

    @staticmethod
    def _checked_entry(binding):
        value = binding.entry
        if (
            type(value) is not UdpEntry
            or _entry(value.identity, value.revision, value.value()) != value
            or canonical(value.value()["intent"]) != binding.intent
        ):
            fail()
        return value

    def _remember(self, error):
        binding = _OWNERS.get(self)
        if type(binding) is _Binding:
            if (
                getattr(binding.owner, "_phase", None) == "identity-uncertain"
                or getattr(binding.engine, "_phase", None) == "owner-uncertain"
            ):
                self._identity_uncertain = True
                self._phase = "identity-uncertain"
        if self._first_error is None:
            self._first_error = error
        self._failure = error
        # Finite phase names keep original nested exceptions through diagnostics.
        self._resource_errors.setdefault(self._phase, error)
        self.ready = False

    def _raise(self, error):
        self._remember(error)
        error.wfp_udp_writer_owner = self
        error.wfp_udp_writer_resources_retired = self.resources_retired
        error.wfp_udp_writer_durable_closed = self.durable_closed
        raise error

    def _cleanup_error(self, error):
        try:
            self.close()
        except BaseException as cleanup:
            error.cleanup_error = cleanup
            error.add_note("Original UDP writer resources or durable completion remain pending.")
        self._raise(error)

    @property
    def intent(self):
        with _LOCK:
            binding = self._binding()
            if self.closed or self._phase not in ("prepared", "ready"):
                fail()
            return binding.intent

    @property
    def entry(self):
        with _LOCK:
            self._caller()
            binding = self._retired if self.closed is True else self._binding()
            if type(binding) is not _Binding:
                fail()
            self._check_identity(binding)
            return self._checked_entry(binding)

    def _original(self, binding):
        owner = binding.owner
        if type(owner) is not primitive.DynamicUdpBlock:
            fail()
        original = (
            owner._retired
            if getattr(owner, "closed", None) is True
            else primitive._OWNERS.get(owner)
        )
        if type(original) is not primitive._Binding or original is not binding.native_binding:
            fail()
        if original.identity != binding.identity or original.intent != binding.intent:
            fail()
        return owner, original

    def add(self):
        """Attempt once after the worker's original-parent acknowledgement."""
        with _LOCK:
            binding = self._binding()
            if self._add_attempted:
                # Only a known committed success is idempotent; no native replay.
                try:
                    if self.ready is not True or self._phase != "ready":
                        fail()
                    owner, original = self._original(binding)
                    if (
                        owner.ready is not True
                        or owner.closed is not False
                        or owner._phase != "ready"
                        or original.engine is not binding.engine
                        or canonical(owner.report) != binding.report
                    ):
                        fail()
                    value = self._checked_entry(binding).value()
                    if value["phase"] != "active" or canonical(value["report"]) != binding.report:
                        fail()
                    return binding.entry
                except BaseException as error:
                    # Core may already be active: retain policy, never auto-close
                    # because a later observation became uncertain.
                    self._raise(error)
            if self.closed or self._phase != "prepared" or self._first_error is not None:
                fail()
            try:
                with defer_worker_interrupt():
                    self._add_attempted = True
                    self._phase = "adding"
                    owner, original = self._original(binding)
                    try:
                        owner.add()
                    finally:
                        binding.engine = (
                            original.engine
                        )  # Original reference, including uncertain open.
                    binding.report = canonical(owner.report)
                    self._phase = "applied"
                    report = json.loads(binding.report)
                    binding.entry = binding.journal.applied(
                        binding.entry,
                        filter_id=report["filter_id"],
                        engine_key_le=report["engine_key_le"],
                    )
                    value = self._checked_entry(binding).value()
                    if value["phase"] != "active" or canonical(value["report"]) != binding.report:
                        fail()
                    self._phase, self.ready = "ready", True
                return binding.entry
            except BaseException as error:
                self._remember(error)
                self._cleanup_error(error)

    def _retirement(self, binding):
        owner, original = self._original(binding)
        if (
            owner.closed is not True
            or owner._phase != "closed"
            or owner._close_attempted is not True
            or original.engine is not binding.engine
            or type(owner.engine_close_confirmed) is not bool
        ):
            fail()
        if original.engine is not None:
            confirmed = _closed_engine_state(original.engine)
            if owner.engine_close_confirmed is not confirmed:
                fail()
            if confirmed is True:
                return "engine"
        if (
            owner.engine_close_confirmed is False
            and original.report is None
            and binding.report is None
        ):
            return "unstarted"  # Exact original empty-state proof, not just a missing report.
        fail()

    def close(self):
        with _LOCK:
            self._caller()
            if self.closed is True:
                if self.resources_retired is not True or self.durable_closed is not True:
                    fail()
                return
            binding = self._binding()
            self.ready = False
            primary = None
            try:
                self._phase = "close-data"
                if (
                    type(binding.journal) is not UdpFilterJournal
                    or type(binding.intent) is not bytes
                    or binding.begin_attempted is not True
                ):
                    fail()
                if binding.entry is None:
                    binding.entry = binding.journal.begin(binding.intent)
                self._checked_entry(binding)
                if binding.report is not None:
                    report = json.loads(binding.report)
                    binding.entry = binding.journal.applied(
                        binding.entry,
                        filter_id=report["filter_id"],
                        engine_key_le=report["engine_key_le"],
                    )
                binding.entry = binding.journal.closing(binding.entry)
            except BaseException as error:
                primary = error
                self._remember(error)
            try:
                self._phase = "close-native"
                owner, _ = self._original(binding)
                with defer_worker_interrupt():
                    if owner.closed is not True:
                        if self._owner_close_attempted:
                            fail()
                        self._owner_close_attempted = True
                        owner.close()
                    kind = self._retirement(binding)
                    self.resources_retired = True
                    self.engine_close_confirmed = kind == "engine"
                    self.never_started = kind == "unstarted"
            except BaseException as error:
                self._remember(error)
                if primary is None:
                    primary = error
                else:
                    primary.cleanup_error = error
            if primary is not None:
                self._raise(primary)
            try:
                self._phase = "close-finalize"
                with defer_worker_interrupt():
                    if self.engine_close_confirmed is True:
                        binding.entry = binding.journal.closed(
                            binding.entry, engine_close_confirmed=True
                        )
                    elif self.never_started is True:
                        binding.entry = binding.journal.unstarted(binding.entry)
                    else:
                        fail()
                    value = self._checked_entry(binding).value()
                    if value["phase"] != "closed" or binding.entry.revision != 3:
                        fail()
                    self.durable_closed = self.closed = True
                    self._phase, self._retired = "closed", binding
                    del _OWNERS[self]
            except BaseException as error:
                self._raise(error)
