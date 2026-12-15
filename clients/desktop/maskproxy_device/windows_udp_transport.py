"""Staged original UDP socket owner; not a controller or interface-generation pin."""

import ipaddress
import os
import socket
import struct
import sysconfig
import threading
from contextlib import contextmanager

from . import windows_interface_ids as identifiers
from . import windows_ip_address as addresses
from . import windows_network_messages as wire
from .errors import ClientError
from .key_process import defer_worker_interrupt

MAX_DATAGRAM = 16384
IO_TIMEOUT = 0.2
_UNICAST_IF = 31  # Windows SDK IP_UNICAST_IF; TASK169/170 independent native proof.
_OWNERS = set()  # Unknown original close retains the actual object, never a saved FD.


def _error(code="windows_udp_transport_unavailable"):
    messages = {
        "invalid_windows_udp_transport": "UDP transport inputs are invalid.",
        "windows_udp_transport_unavailable": "The original Windows UDP transport is unavailable.",
        "windows_udp_close_uncertain": "The original Windows UDP socket close is unconfirmed.",
    }
    return ClientError(code, messages[code])


def _ipv4(value):
    if type(value) is not str or not 1 <= len(value) <= 15:
        raise _error("invalid_windows_udp_transport")
    try:
        parsed = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise _error("invalid_windows_udp_transport") from None
    if str(parsed) != value or parsed.is_unspecified or parsed.is_multicast or parsed.is_reserved:
        raise _error("invalid_windows_udp_transport")
    return value


def _inputs(interface, source, peer, port):
    try:
        identifiers._validate(interface)
        if identifiers._guid(interface.guid) != interface.guid or interface.index > 0xFFFFFF:
            raise _error("invalid_windows_udp_transport")
        identity = identifiers.InterfaceIds(interface.guid, interface.luid, interface.index)
    except (ClientError, TypeError, ValueError, AttributeError):
        raise _error("invalid_windows_udp_transport") from None
    if type(port) is not int or not 1 <= port <= 65535:
        raise _error("invalid_windows_udp_transport")
    return identity, _ipv4(source), (_ipv4(peer), port)


def _supported():
    return os.name == "nt" and struct.calcsize("P") == 8 and sysconfig.get_platform() == "win-amd64"


def _same_endpoint(value, expected):
    return (
        type(value) is tuple
        and len(value) == 2
        and type(value[0]) is str
        and type(value[1]) is int
        and value == expected
    )


def _new_socket():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)


class WindowsUdpTransport:
    """Creator-thread, finite-datagram endpoint; success is not a delivery receipt.

    Explicit IPv4 source and numeric peer only. No DNS, host configuration writes,
    retries, descriptor adoption, controller integration or kernel cancellation claim.
    """

    def __init__(self, interface, source, peer, port):
        self._socket = None
        self._state, self._busy, self._close_attempted = "closed", False, False
        self._thread = threading.current_thread()
        self._failed = False
        self._interface, self._source, self._peer = _inputs(interface, source, peer, port)
        self._local = None
        if not _supported():
            raise _error()
        self._state, self._busy = "opening", True
        try:
            with defer_worker_interrupt():
                _OWNERS.add(self)
                self._observe()
                self._socket = _new_socket()
                sock = self._socket
                if sock.get_inheritable() is not False or self._option() != 0:
                    raise _error()
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                sock.settimeout(IO_TIMEOUT)
                sock.bind((self._source, 0))
                # Bytes avoid signed-C-int overflow for valid unsigned DWORD values.
                sock.setsockopt(
                    socket.IPPROTO_IP, _UNICAST_IF, struct.pack("!I", self._interface.index)
                )
                sock.connect(self._peer)
                local = sock.getsockname()
                if (
                    type(local) is not tuple
                    or len(local) != 2
                    or local[0] != self._source
                    or type(local[1]) is not int
                    or not 1 <= local[1] <= 65535
                ):
                    raise _error()
                self._local = local
                self._check()
                self._state = "open"
        except BaseException as error:
            self._abort(error)
        finally:
            self._busy = False

    @property
    def closed(self):
        return self._state == "closed"

    @property
    def local_address(self):
        """Detached immutable observation, never socket or interface ownership proof."""
        return self._local

    def _observe(self):
        identity = identifiers.observe_interface(self._interface.guid, expected=self._interface)
        if identity != self._interface:
            raise _error()
        request = wire.AddressRequest("add", 0, 2, self._source, 32, self._interface.index)
        # Existing observer uses these fields only as a readonly query selector.
        value = addresses.observe_address(self._interface.guid, request)
        addresses._validate(value)
        if (
            value.interface != self._interface
            or value.family != 2
            or value.address != self._source
            or dict(value.fields)["DadState"] != 4
            or dict(value.fields)["ValidLifetime"] == 0
        ):
            raise _error()

    def _option(self):
        raw = self._socket.getsockopt(socket.IPPROTO_IP, _UNICAST_IF, 4)
        if type(raw) is not bytes or len(raw) != 4:
            raise _error()
        return struct.unpack("=I", raw)[0]

    def _check(self):
        self._observe()
        sock = self._socket
        timeout = sock.gettimeout()
        if (
            self._option() != self._interface.index
            or sock.get_inheritable() is not False
            or type(timeout) is not float
            or timeout != IO_TIMEOUT
            or not _same_endpoint(sock.getsockname(), self._local)
            or not _same_endpoint(sock.getpeername(), self._peer)
        ):
            raise _error()

    def _enter(self):
        if (
            threading.current_thread() is not self._thread
            or self._busy
            or self._state != "open"
            or self._failed
        ):
            error = _error()
            if self._state == "unknown":
                error.cleanup_owner = self
            raise error
        self._busy = True

    @contextmanager
    def _operation(self):
        entered = False
        try:
            with defer_worker_interrupt():
                self._enter()
                entered = True
                yield
        except BaseException as error:
            if entered:
                self._abort(error)
            raise
        finally:
            if entered:
                self._busy = False

    def _retire(self):
        if self.closed:
            return True, None
        if self._close_attempted:
            return False, None
        try:
            with defer_worker_interrupt():
                self._close_attempted = True
                self._state = "unknown"  # Record attempt before the original native close.
                if self._socket is not None and self._socket.close() is not None:
                    raise _error("windows_udp_close_uncertain")
                self._socket = None
                self._state = "closed"
                _OWNERS.discard(self)
        except BaseException as error:
            return self.closed, error
        return True, None

    def _abort(self, original_error):
        self._failed = True
        known, close_error = self._retire()
        error = _error() if isinstance(original_error, Exception) else original_error
        if not known:
            error.cleanup_owner = self
        if close_error is not None:
            error.add_note("Original UDP socket closure encountered an error.")
        raise error from None

    def send(self, payload):
        if type(payload) is not bytes or not 1 <= len(payload) <= MAX_DATAGRAM:
            raise _error("invalid_windows_udp_transport")
        with self._operation():
            self._check()
            sent = self._socket.send(payload)  # One send; never replay an uncertain result.
            if type(sent) is not int or sent != len(payload):
                raise _error()
            self._check()

    def receive(self):
        with self._operation():
            self._check()
            try:
                payload = self._socket.recv(MAX_DATAGRAM + 1)
            except TimeoutError:
                self._check()
                return None
            if type(payload) is not bytes or not 1 <= len(payload) <= MAX_DATAGRAM:
                raise _error()
            self._check()
            return payload

    def close(self):
        if threading.current_thread() is not self._thread or self._busy:
            error = _error()
            error.cleanup_owner = self
            raise error
        if self.closed:
            return
        entered = False
        try:
            with defer_worker_interrupt():
                self._busy = True
                entered = True
                known, caught = self._retire()
                if caught is not None or not known:
                    self._failed = True
                    error = (
                        _error("windows_udp_close_uncertain")
                        if caught is None or isinstance(caught, Exception)
                        else caught
                    )
                    if not known:
                        error.cleanup_owner = self
                    raise error from None
        finally:
            if entered:
                self._busy = False
