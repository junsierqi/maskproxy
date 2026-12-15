"""One owned preparation worker; tickets stay short-lived, one-use and in memory."""

import threading
import time

from .authorization import Ticket
from .errors import ClientError
from .key_process import BoundedWorker
from .transport import BUSINESS_ERRORS

REFRESH_AFTER_SECONDS = 20
MAX_READY_AGE_SECONDS = 30


def fail(code):
    raise ClientError(
        code,
        {
            "ticket_buffer_closed": "Device authorization preparation has stopped.",
            "ticket_buffer_cleanup": "Device authorization preparation has not stopped safely.",
            "invalid_prepared_ticket": "A fresh device authorization ticket is required.",
        }[code],
    ) from None


class PreparedTickets:
    def __init__(self, authorization):
        self.authorization = authorization
        self.condition = threading.Condition()
        self.thread = None
        self.ready = self.failure = None
        self.epoch = 0
        self.stopping = self.closed = self.reported = self.uncertain = False

    def start(self):
        with self.condition:
            if self.thread is not None or self.stopping:
                fail("ticket_buffer_closed")
            self.thread = threading.Thread(
                target=self._run, name="device-ticket-preparation", daemon=True
            )
            self.thread.start()

    def _run(self):
        try:
            while True:
                with self.condition:
                    if self.stopping:
                        return
                    if self.ready is not None:
                        ticket, created, wall = self.ready
                        age, now = time.monotonic() - created, time.time()
                        if (
                            0 <= age < REFRESH_AFTER_SECONDS
                            and wall <= now < ticket.expires_at - 10
                        ):
                            self.condition.wait(
                                min(0.2, REFRESH_AFTER_SECONDS - age, ticket.expires_at - 10 - now)
                            )
                            continue
                    epoch = self.epoch
                # No shared state DB, management writes, enrollment or retries.
                ticket = self.authorization.ticket()
                now, wall = time.monotonic(), time.time()
                binding = self.authorization.binding
                if (
                    not isinstance(ticket, Ticket)
                    or ticket.binding_id != binding.id
                    or ticket.generation != binding.generation
                    or ticket.username != "mpd_" + binding.id
                    or type(ticket.expires_at) is not int
                    or not wall + 10 < ticket.expires_at <= wall + 50
                ):
                    fail("invalid_prepared_ticket")
                with self.condition:
                    if self.stopping:
                        return
                    if epoch == self.epoch:
                        self.ready = ticket, now, wall
                    self.condition.notify_all()
        except BaseException as error:
            with self.condition:
                self.ready = None
                self.failure = error
                # A lower helper's error is not proof of its retirement. Keep
                # intent for uncertainty; known server business denial is safe.
                self.uncertain = not (
                    isinstance(error, ClientError) and error.code in BUSINESS_ERRORS
                )
                self.condition.notify_all()

    def _check(self):
        if self.failure is not None:
            self.reported = True
            raise self.failure
        if self.stopping or self.thread is None:
            fail("ticket_buffer_closed")

    def poll(self):
        with self.condition:
            self._check()

    def take(self):
        with self.condition:
            self._check()
            if self.ready is None:
                return None
            ticket, created, wall = self.ready
            self.ready = None  # Consume before handing it to the sole writer.
            self.condition.notify_all()
            age, now = time.monotonic() - created, time.time()
            if not 0 <= age < MAX_READY_AGE_SECONDS or now < wall or ticket.expires_at - now <= 5:
                return None
            return ticket

    def invalidate(self):
        with self.condition:
            self._check()
            self.epoch += 1
            self.ready = None
            self.condition.notify_all()

    def close(self, *, timeout=35):
        if type(timeout) not in (int, float) or not 0 < timeout <= 35:
            raise ValueError("Invalid preparation cleanup bound")
        with self.condition:
            self.stopping = True
            self.ready = None
            self.condition.notify_all()
            thread = self.thread
        if thread is not None and thread.ident is not None:
            thread.join(timeout)
            if thread.is_alive():
                try:
                    fail("ticket_buffer_cleanup")
                except ClientError as error:
                    error.ticket_owner = self
                    raise
        owner = getattr(self.failure, "cleanup_owner", None)
        if isinstance(owner, BoundedWorker) and not owner.closed:
            try:
                owner.close()
                if not owner.closed:
                    fail("ticket_buffer_cleanup")
            except BaseException as error:
                self.uncertain = True
                error.ticket_owner = self
                raise
        self.closed = True
        with self.condition:
            if self.failure is not None and not self.reported:
                self.reported = True
                raise self.failure
