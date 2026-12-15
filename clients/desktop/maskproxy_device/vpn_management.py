"""Private reverse management channel, verified before any command or secret."""

import os
import re
import secrets
import socket
import stat
import struct
import time
from dataclasses import dataclass

from .authorization import Binding, Ticket, generation, identifier
from .errors import ClientError
from .key_process import defer_worker_interrupt
from .private_storage import private_directory
from .vpn_process import GuardedProcess


def fail():
    raise ClientError(
        "vpn_management_failed", "The private client control connection was rejected."
    ) from None


def dns_failed():
    raise ClientError("vpn_dns_failed", "The VPN DNS helper did not report success.") from None


@dataclass(frozen=True, slots=True)
class Event:
    kind: str
    delay: int = 0


class ManagementListener:
    def __init__(self, directory=None, *, binding=None):
        self.socket, self.path, self.inode = None, None, None
        self.binding = binding
        if binding is not None and (
            not isinstance(binding, Binding)
            or not identifier(binding.id)
            or not generation(binding.generation)
        ):
            fail()
        try:
            if os.name == "nt":
                self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                self.socket.bind(("127.0.0.1", 0))
                self.address = self.socket.getsockname()
                self.arguments = ["--management", "127.0.0.1", str(self.address[1])]
            else:
                self.path = private_directory(directory) / ("m-" + secrets.token_hex(6) + ".sock")
                if len(os.fsencode(self.path)) > 100:
                    fail()
                self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.socket.bind(str(self.path))
                info = self.path.lstat()
                self.inode = (info.st_dev, info.st_ino)
                self.path.chmod(0o600)
                self.address = str(self.path)
                self.arguments = ["--management", self.address, "unix"]
            self.arguments.extend(
                ["--management-client", "--management-query-passwords", "--management-hold"]
            )
            self.socket.listen(4)
        except BaseException as error:
            self.close()
            if isinstance(error, (OSError, ValueError, TypeError)):
                fail()
            raise

    def accept(self, process, *, timeout=10):
        connection = None
        try:
            if (
                not isinstance(process, GuardedProcess)
                or self.socket is None
                or type(timeout) not in (int, float)
                or not 0 < timeout <= 10
            ):
                fail()
            deadline, rejected = time.monotonic() + timeout, 0
            while time.monotonic() < deadline and rejected < 8:
                if process.poll() is not None:
                    fail()
                self.socket.settimeout(min(0.1, max(0.001, deadline - time.monotonic())))
                try:
                    connection, _ = self.socket.accept()
                except TimeoutError:
                    continue
                if os.name == "nt":
                    from .vpn_peer_windows import owns_peer

                    verified = owns_peer(connection, process.pid)
                else:
                    pid, uid, _gid = struct.unpack(
                        "iII", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    )
                    verified = pid == process.pid and uid == os.geteuid()
                if verified and process.poll() is None:
                    stream = _ManagementStream(connection, binding=self.binding)
                    connection = None  # stream owns the verified socket
                    try:
                        self.close()
                        stream.enable_state()
                    except BaseException:
                        stream.close()
                        raise
                    return stream
                connection.close()
                connection = None
                rejected += 1
            fail()
        except BaseException as error:
            if connection is not None:
                connection.close()
            self.close()
            if isinstance(error, (OSError, ValueError, TypeError)):
                fail()
            raise

    def close(self):
        if self.socket is not None:
            self.socket.close()
            self.socket = None
        if self.path is not None and self.inode is not None:
            try:
                info = self.path.lstat()
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == self.inode:
                    self.path.unlink()
            except FileNotFoundError:
                pass
            finally:
                self.inode = None

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.close()


class _ManagementStream:
    """Internal: normal callers obtain this only from verified Listener.accept.

    Tests can construct it with a raw socketpair explicitly as protocol fixtures.
    No binding means observation only; credentials cannot be sent.
    """

    def __init__(self, connection, *, binding=None):
        self.socket, self.binding = connection, binding
        self.buffer, self.partial_since = b"", None
        self.stopping = False
        self.dns_required = self.dns_applied = self.authorization_sent = False
        self.retirement_required = False
        self.ever_hold_released = self.hold_observed = self.ever_dns = False
        self.dns_uncertain = self.shutdown_eof = False
        self.last_dns = None
        self.final_exit = None
        self.failed, self.auth_pending, self.hold_pending, self.state_enabled = (
            False,
            False,
            False,
            False,
        )

    def close(self):
        if not self.shutdown_eof:
            self.dns_uncertain = True
        self.failed = True
        self.buffer = b""
        self.auth_pending = self.hold_pending = False
        self.dns_applied = self.authorization_sent = False
        self.socket.close()

    def _send(self, data):
        if self.failed or self.stopping:
            fail()
        self._write(data)

    def _write(self, data):
        try:
            self.socket.settimeout(2)
            self.socket.sendall(data)
        except BaseException as error:
            self.close()
            if isinstance(error, OSError):
                fail()
            raise

    def request_stop(self):
        """One fixed command; successful send is not proof of process exit."""
        if self.failed or self.stopping:
            fail()
        # Become terminal before I/O, including cancellation during the write.
        self.stopping = True
        self.buffer, self.partial_since = b"", None
        self.auth_pending = self.hold_pending = False
        self.dns_applied = self.authorization_sent = False
        self._write(b"signal SIGTERM\n")

    def begin_shutdown(self, *, send_signal=True):
        """Terminal read-only drain; pending input is evidence, never discarded."""
        if self.failed or self.stopping or type(send_signal) is not bool:
            fail()
        self.stopping = True
        self.auth_pending = self.hold_pending = False
        if send_signal:
            self._write(b"signal SIGTERM\n")

    def drain_shutdown(self, deadline):
        """Bounded original peer EOF; never writes credentials or HOLD commands."""
        total = lines = 0
        try:
            if not self.stopping or self.failed or not self.dns_required:
                fail()
            while not self.shutdown_eof:
                if time.monotonic() >= deadline:
                    fail()
                while b"\n" in self.buffer:
                    raw, self.buffer = self.buffer.split(b"\n", 1)
                    raw = raw.removesuffix(b"\r")
                    lines += 1
                    if lines > 512 or len(raw) > 8192 or any(n < 32 and n != 9 for n in raw):
                        fail()
                    line = raw.decode("utf-8", errors="strict")
                    if line.startswith(">LOG:"):
                        self._dns_log(line, terminal=True)
                    elif line.startswith(("ERROR:", ">FATAL:")):
                        fail()
                    elif line.startswith(">STATE:"):
                        fields = line[7:].split(",")
                        if (
                            not 3 <= len(fields) <= 16
                            or not re.fullmatch(r"0|[1-9][0-9]{0,18}", fields[0])
                            or not re.fullmatch(r"[A-Z_]{1,32}", fields[1])
                        ):
                            fail()
                    elif line.startswith(">HOLD:"):
                        hold = re.fullmatch(
                            r">HOLD:Waiting for hold release:(0|[1-9][0-9]{0,3})", line
                        )
                        if hold is None or int(hold[1]) > 3600:
                            fail()
                    elif line.startswith(">PASSWORD:"):
                        if line != ">PASSWORD:Need 'Auth' username/password":
                            fail()
                    elif line and not line.startswith((">INFO:", "SUCCESS:")):
                        fail()
                    if time.monotonic() >= deadline:
                        fail()
                if len(self.buffer) > 8192:
                    fail()
                self.socket.settimeout(min(0.1, max(0.001, deadline - time.monotonic())))
                try:
                    data = self.socket.recv(4096)
                except TimeoutError:
                    continue
                total += len(data)
                if total > 65536 or len(self.buffer) + len(data) > 16384:
                    fail()
                if not data:
                    if self.buffer:
                        fail()
                    self.shutdown_eof = True
                else:
                    self.buffer += data
        except BaseException:
            self.dns_uncertain = True
            raise

    def shutdown_receipt(self):
        # HOLD is sticky before sending its release, so partial writes cannot
        # accidentally become evidence that no network operation was possible.
        if self.hold_observed and not self.ever_hold_released and not self.ever_dns:
            return "held-before-network"
        if (
            self.shutdown_eof
            and self.final_exit == 0
            and type(self.final_exit) is int
            and not self.dns_uncertain
            and self.last_dns == "down"
            and self.ever_dns
        ):
            return "dns-down-eof"
        return None

    def enable_state(self):
        if self.state_enabled:
            self.close()
            fail()
        self._send(b"state on\n")
        self.state_enabled = True

    def enable_dns_results(self):
        """Linux controller only, on the verified stream before releasing HOLD."""
        if self.binding is None or not self.state_enabled or self.dns_required:
            self.close()
            fail()
        self.dns_required = True
        self._send(b"log on\n")  # Realtime only; never request historical entries.

    def hold_release(self):
        if self.binding is None or not self.hold_pending:
            self.close()
            fail()
        self.ever_hold_released = True
        self._send(b"hold release\n")
        self.hold_pending = False

    def credentials(self, ticket):
        try:
            if (
                not self.auth_pending
                or not isinstance(ticket, Ticket)
                or self.binding is None
                or ticket.binding_id != self.binding.id
                or not generation(ticket.generation)
                or ticket.generation != self.binding.generation
                or ticket.username != "mpd_" + self.binding.id
                or not isinstance(ticket.password, str)
                or not re.fullmatch(r"[a-f0-9]{64}", ticket.password)
                or type(ticket.expires_at) is not int
                or not time.time() < ticket.expires_at <= time.time() + 50
            ):
                raise ValueError
            self._send(
                (
                    'username "Auth" '
                    + ticket.username
                    + '\npassword "Auth" '
                    + ticket.password
                    + "\n"
                ).encode("ascii")
            )
            self.auth_pending = False
            self.authorization_sent = True
        except BaseException as error:
            self.close()
            if isinstance(error, (ValueError, TypeError, AttributeError)):
                fail()
            raise

    def _dns_log(self, line, *, terminal=False):
        fields = line[5:].split(",", 2)
        if (
            not self.dns_required
            or len(fields) != 3
            or not re.fullmatch(r"0|[1-9][0-9]{0,18}", fields[0])
            or not re.fullmatch(r"[A-Z]{0,8}", fields[1])
        ):
            fail()
        message = fields[2]
        if not message.startswith(("dns up command exited", "dns down command exited")):
            return  # No raw log payload or history is retained or emitted.
        result = re.fullmatch(
            r"dns (up|down) command exited with status (-1|0|[1-9][0-9]{0,2})", message
        )
        if result is None or int(result[2]) > 255:
            self.dns_uncertain = True
            fail()
        self.ever_dns = True
        if result[2] != "0":
            self.dns_uncertain = True
            dns_failed()
        self.last_dns = result[1]
        if result[1] == "up":
            if not terminal and (
                not self.authorization_sent or self.auth_pending or self.dns_applied
            ):
                fail()
            self.dns_applied = True
        else:
            self.dns_applied = False

    def _line(self, line):
        if not line or line.startswith((">INFO:", "SUCCESS:")):
            return None
        if line.startswith(">HOLD:Waiting for hold release:"):
            delay = line.rsplit(":", 1)[1]
            if (
                self.hold_pending
                or not re.fullmatch(r"0|[1-9][0-9]{0,3}", delay)
                or int(delay) > 3600
            ):
                fail()
            self.hold_pending = True
            self.hold_observed = True
            self.dns_applied = self.authorization_sent = False
            return Event("hold", int(delay))
        if line.startswith(">LOG:"):
            self._dns_log(line)
            return None
        if line == ">PASSWORD:Need 'Auth' username/password":
            if self.auth_pending:
                fail()
            self.auth_pending = True
            return Event("auth")
        if line.startswith((">PASSWORD:", "ERROR:", ">FATAL:")):
            fail()
        if line.startswith(">STATE:"):
            fields = line[7:].split(",")
            if not 3 <= len(fields) <= 16 or not re.fullmatch(r"0|[1-9][0-9]{0,18}", fields[0]):
                fail()
            if fields[1] == "CONNECTED":
                if fields[2] != "SUCCESS":
                    fail()
                if self.dns_required and not (self.dns_applied and self.authorization_sent):
                    dns_failed()
                return Event("connected")
            if fields[1] in {"RECONNECTING", "EXITING"}:
                self.dns_applied = self.authorization_sent = False
                if fields[1] == "EXITING" and not self.retirement_required:
                    self.close()
                return Event(fields[1].lower())
            return None
        fail()

    def receive(self, *, timeout=0.1):
        if not self.retirement_required:
            return self._receive(timeout=timeout)
        # Replay cancellation only after bytes and sticky result state have
        # been adopted. The terminal reader can then finish this same peer.
        # A synchronous I/O/protocol failure still closes the channel below.
        failure = None
        try:
            with defer_worker_interrupt():
                try:
                    return self._receive(timeout=timeout)
                except BaseException as error:
                    failure = error
                    raise
        except BaseException as error:
            if failure is not None and error is not failure:
                failure.add_note("Cancellation followed the original management failure.")
                raise failure from None
            raise

    def _receive(self, *, timeout):
        try:
            if (
                self.failed
                or self.stopping
                or type(timeout) not in (int, float)
                or not 0 < timeout <= 2
            ):
                fail()
            now = time.monotonic()
            if self.partial_since is not None and now - self.partial_since >= 2:
                fail()
            self.socket.settimeout(
                min(timeout, max(0.001, 2 - (now - self.partial_since)))
                if self.partial_since is not None
                else timeout
            )
            try:
                data = self.socket.recv(4096)
            except TimeoutError:
                if self.partial_since is not None and time.monotonic() - self.partial_since >= 2:
                    fail()
                return []
            if not data:
                fail()
            self.buffer += data
            if len(self.buffer) > 16384:
                fail()
            events, lines = [], 0
            while b"\n" in self.buffer:
                raw, self.buffer = self.buffer.split(b"\n", 1)
                raw = raw.removesuffix(b"\r")
                lines += 1
                if len(raw) > 8192 or lines > 64 or any(value < 32 and value != 9 for value in raw):
                    fail()
                event = self._line(raw.decode("utf-8", errors="strict"))
                if event is not None:
                    events.append(event)
            if len(self.buffer) > 8192:
                fail()
            self.partial_since = (
                (time.monotonic() if lines or self.partial_since is None else self.partial_since)
                if self.buffer
                else None
            )
            return events
        except BaseException as error:
            self.close()
            if isinstance(error, (OSError, ValueError, TypeError, UnicodeError)):
                fail()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.close()
