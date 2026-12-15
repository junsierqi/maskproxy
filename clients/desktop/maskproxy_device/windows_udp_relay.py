"""Inactive original UDP bridge; endpoint filtering is not process authentication."""

import socket
import threading
from contextlib import contextmanager

from . import windows_udp_transport as transport
from .errors import ClientError
from .key_process import defer_worker_interrupt

_OWNERS = set()  # Keep actual resources after uncertain close, never saved descriptors.


def _error(code="windows_udp_relay_unavailable"):
    return ClientError(
        code,
        {
            "invalid_windows_udp_relay": "UDP relay inputs are invalid.",
            "windows_udp_relay_unavailable": "The original Windows UDP relay is unavailable.",
            "windows_udp_relay_close_uncertain": "Original UDP relay closure is unconfirmed.",
        }[code],
    )


def _new_socket():
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)


class WindowsUdpRelay:
    """One finite step on the creator thread, with no queue, worker or IO replay.

    The explicit core port must be provisioned separately. A matching UDP tuple
    does not authenticate its process, pin port generation, or authorize a device.
    This component is not connected to the controller or billing system.
    """

    def __init__(self, interface, source, peer, port, core_port):
        self._socket = self._transport = None
        self._socket_attempted = self._transport_attempted = False
        self._socket_closed = self._transport_closed = True
        self._state, self._busy = "closed", False
        self._thread = threading.current_thread()
        self._local = None
        if type(core_port) is not int or not 1 <= core_port <= 65535:
            raise _error("invalid_windows_udp_relay")
        interface, source, remote = transport._inputs(interface, source, peer, port)
        self._peer = ("127.0.0.1", core_port)
        if not transport._supported():
            raise _error()
        self._state, self._busy = "opening", True
        try:
            with defer_worker_interrupt():
                _OWNERS.add(self)
                try:
                    self._transport = transport.WindowsUdpTransport(interface, source, *remote)
                    self._transport_closed = False
                except BaseException as error:
                    # The internal original constructor already attempted its close.
                    # Preserve its actual cleanup witness; never retry that attempt.
                    self._transport = getattr(error, "cleanup_owner", None)
                    if self._transport is not None:
                        self._transport_closed = False
                        self._transport_attempted = True
                    raise
                self._socket = _new_socket()
                self._socket_closed = False
                if self._socket.get_inheritable() is not False:
                    raise _error()
                self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                self._socket.settimeout(transport.IO_TIMEOUT)
                self._socket.bind(("127.0.0.1", 0))
                self._local = self._socket.getsockname()
                if (
                    type(self._local) is not tuple
                    or len(self._local) != 2
                    or self._local[0] != "127.0.0.1"
                    or type(self._local[1]) is not int
                    or not 1 <= self._local[1] <= 65535
                    or self._local == self._peer
                ):
                    raise _error()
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
        """Detached listener observation, not proof of the core's identity."""
        return self._local

    def _check(self):
        sock = self._socket
        timeout = sock.gettimeout()
        if (
            self._transport.closed is not False
            or sock.get_inheritable() is not False
            or type(timeout) is not float
            or timeout != transport.IO_TIMEOUT
            or sock.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE) != 1
            or not transport._same_endpoint(sock.getsockname(), self._local)
        ):
            raise _error()

    @contextmanager
    def _operation(self):
        entered = False
        try:
            with defer_worker_interrupt():
                if (
                    threading.current_thread() is not self._thread
                    or self._busy
                    or self._state != "open"
                ):
                    error = _error()
                    if not self.closed:
                        error.cleanup_owner = self
                    raise error
                self._busy, entered = True, True
                yield
        except BaseException as error:
            if entered:
                self._abort(error)
            raise
        finally:
            if entered:
                self._busy = False

    def _retire(self):
        caught = []
        with defer_worker_interrupt():
            self._state = "unknown"
            if not self._socket_closed and not self._socket_attempted:
                self._socket_attempted = True
                try:
                    if self._socket.close() is not None:
                        raise _error("windows_udp_relay_close_uncertain")
                    self._socket_closed = True
                    self._socket = None
                except BaseException as error:
                    caught.append(error)
            if not self._transport_closed and not self._transport_attempted:
                self._transport_attempted = True
                try:
                    if self._transport.close() is not None or self._transport.closed is not True:
                        raise _error("windows_udp_relay_close_uncertain")
                    self._transport_closed = True
                    self._transport = None
                except BaseException as error:
                    caught.append(error)
            if self._socket_closed and self._transport_closed:
                self._state = "closed"
                _OWNERS.discard(self)
        return caught

    def _abort(self, original):
        caught = self._retire()
        error = (
            next((item for item in caught if not isinstance(item, Exception)), _error())
            if isinstance(original, Exception)
            else original
        )
        if not self.closed:
            error.cleanup_owner = self
        raise error from None

    def step(self):
        """Return (outbound_datagrams, inbound_datagrams), never billing counters.

        One foreign local datagram is dropped per call, without starving the
        remote direction. No first-sender latching or automatic port discovery.
        """
        with self._operation():
            self._check()
            outbound = inbound = 0
            try:
                payload, sender = self._socket.recvfrom(transport.MAX_DATAGRAM + 1)
            except TimeoutError:
                payload, sender = None, None
            self._check()
            if transport._same_endpoint(sender, self._peer):
                if type(payload) is not bytes or not 1 <= len(payload) <= transport.MAX_DATAGRAM:
                    raise _error()
                self._transport.send(payload)
                outbound = 1
            payload = self._transport.receive()
            self._check()
            if payload is not None:
                if type(payload) is not bytes or not 1 <= len(payload) <= transport.MAX_DATAGRAM:
                    raise _error()
                sent = self._socket.sendto(payload, self._peer)
                if type(sent) is not int or sent != len(payload):
                    raise _error()
                self._check()
                inbound = 1
            return outbound, inbound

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
                self._busy, entered = True, True
                caught = self._retire()
                if caught or not self.closed:
                    error = next(
                        (item for item in caught if not isinstance(item, Exception)),
                        _error("windows_udp_relay_close_uncertain"),
                    )
                    if not self.closed:
                        error.cleanup_owner = self
                    raise error from None
        finally:
            if entered:
                self._busy = False
