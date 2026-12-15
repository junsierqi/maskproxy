"""Actual local UDP peers exercise the public probe and CLI on both platforms."""

import heapq
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from traffic_probe import udp_probe


@contextmanager
def peer(policy=None, *, flood=False, ipv6=False):
    connection = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
    try:
        connection.bind(("::1" if ipv6 else "127.0.0.1", 0))
    except OSError:
        connection.close()
        if ipv6:
            raise unittest.SkipTest("IPv6 loopback unavailable") from None
        raise
    connection.settimeout(0.005)
    stop = threading.Event()
    errors = []
    queue = []
    ordinal = 0
    sender = None

    def send_flood(address):
        while not stop.is_set():
            try:
                connection.sendto(b"foreign-run" * 64, address)
            except OSError:
                return

    def serve():
        nonlocal ordinal, sender
        try:
            while not stop.is_set():
                try:
                    payload, address = connection.recvfrom(65536)
                except TimeoutError:
                    payload = None
                except ConnectionResetError:
                    continue  # A closed UDP client can produce an ICMP reset on Windows.
                if payload is not None:
                    if flood and sender is None:
                        sender = threading.Thread(target=send_flood, args=(address,), daemon=True)
                        sender.start()
                    replies = policy(payload) if policy else [(0, payload)]
                    for delay, value in replies:
                        ordinal += 1
                        heapq.heappush(queue, (time.monotonic() + delay, ordinal, value, address))
                while queue and queue[0][0] <= time.monotonic():
                    _deadline, _number, value, address = heapq.heappop(queue)
                    connection.sendto(value, address)
        except OSError as error:
            if not stop.is_set():
                errors.append(error)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield connection.getsockname()[1]
    finally:
        stop.set()
        thread.join(timeout=2)
        if sender is not None:
            sender.join(timeout=2)
        connection.close()
        if thread.is_alive() or (sender is not None and sender.is_alive()):
            raise RuntimeError("Fixture echo thread did not stop")
        if errors:
            raise errors[0]


def sequence(payload):
    return struct.unpack("!Q", payload[16:24])[0]


class ProbeTests(unittest.TestCase):
    def probe(self, port, **options):
        return udp_probe("127.0.0.1", port, duration=0.3, interval=0.03, drain=0.15, **options)

    def command(self, port, *extra):
        return subprocess.run(
            [
                sys.executable,
                str(Path(__file__).with_name("traffic_probe.py")),
                "127.0.0.1",
                str(port),
                "--duration",
                ".3",
                "--interval",
                ".03",
                "--drain",
                ".15",
                *extra,
            ],
            capture_output=True,
            text=True,
            timeout=4,
        )

    def test_real_echo_has_exact_unique_counts_and_received_only_rtt(self):
        with peer() as port:
            result = self.probe(port, include_trace=True)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["sent"], 10)
        self.assertEqual(result["received"], 10)
        self.assertEqual(result["missing"], 0)
        self.assertEqual(result["sent_payload_bytes"], 1280)
        self.assertEqual(result["rtt_received_ms"]["p99"] is None, False)
        self.assertEqual(len(result["trace"]["sent"]), 10)
        self.assertEqual(len(result["trace"]["received"]), 10)
        self.assertTrue(all("payload" not in row for row in result["trace"]["received"]))

    def test_dropped_packets_do_not_become_successful_later_replies(self):
        def drop(payload):
            return [] if sequence(payload) % 3 == 0 else [(0, payload)]

        with peer(drop) as port:
            result = self.probe(port, include_trace=True)
        expected_missing = sum(row["sequence"] % 3 == 0 for row in result["trace"]["sent"])
        self.assertEqual(result["missing"], expected_missing)
        self.assertEqual(result["received"] + result["missing"], result["sent"])
        self.assertEqual(result["status"], "failed")

    def test_delayed_first_packet_reorders_without_being_counted_twice(self):
        def delay(payload):
            index = sequence(payload)
            if index == 0:
                return [(0.12, payload)]
            return [(0, payload), (0.01, payload)] if index == 1 else [(0, payload)]

        with peer(delay) as port:
            result = self.probe(port, late_ms=50)
        self.assertEqual(result["missing"], 0)
        self.assertEqual(result["received"], result["sent"])
        self.assertEqual(result["duplicates"], 1)
        self.assertGreaterEqual(result["reordered"], 1)
        self.assertGreaterEqual(result["late"], 1)
        self.assertEqual(result["status"], "failed")

    def test_reordering_alone_is_not_reported_as_packet_loss(self):
        def reorder(payload):
            return [(0.08 if sequence(payload) == 0 else 0, payload)]

        with peer(reorder) as port:
            result = self.probe(port)
        self.assertEqual(result["status"], "ok")
        self.assertGreaterEqual(result["reordered"], 1)
        self.assertEqual(result["missing"], 0)
        self.assertEqual(result["duplicates"], 0)

    def test_trace_cap_does_not_cap_metrics_or_allow_unbounded_duplicate_storage(self):
        def duplicate(payload):
            return [(0, payload), (0.01, payload)]

        with peer(duplicate) as port, patch("traffic_probe.MAX_TRACE_RECEIVES", 2):
            result = self.probe(port, include_trace=True)
        trace = result["trace"]
        self.assertEqual(len(trace["received"]), 2)
        self.assertEqual(
            trace["truncated_receive_events"], result["received"] + result["duplicates"] - 2
        )
        self.assertEqual(result["received"], result["sent"])

    def test_corruption_unknown_run_and_unknown_sequence_are_not_accepted(self):
        def corrupt(payload):
            if sequence(payload) != 0:
                return [(0, payload)]
            return [
                (0, b"x" + payload[1:]),
                (0, payload[:16] + struct.pack("!Q", 999999) + payload[24:]),
                (0, payload[:-1] + b"x"),
                (0, payload),
            ]

        with peer(corrupt) as port:
            result = self.probe(port)
        self.assertEqual(result["received"], result["sent"])
        self.assertEqual(result["invalid"], 3)
        self.assertEqual(result["duplicates"], 0)
        self.assertEqual(result["status"], "failed")

    def test_no_echo_reports_loss_and_null_rtt_instead_of_zero_latency(self):
        with peer(lambda _payload: []) as port:
            result = self.probe(port)
        self.assertGreater(result["sent"], 0)
        self.assertEqual(result["missing"], result["sent"])
        self.assertEqual(result["loss_percent"], 100)
        self.assertTrue(all(value is None for value in result["rtt_received_ms"].values()))
        self.assertEqual(result["status"], "failed")

    def test_continuous_foreign_reply_flood_cannot_starve_deadline(self):
        started = time.monotonic()
        with peer(flood=True) as port:
            result = self.probe(port)
        self.assertLess(time.monotonic() - started, 2)
        self.assertGreater(result["invalid"], 0)
        self.assertLess(result["elapsed_seconds"], 1)
        self.assertEqual(result["status"], "failed")

    def test_ipv6_loopback_when_available(self):
        with peer(ipv6=True) as port:
            result = udp_probe("::1", port, duration=0.3, interval=0.03, drain=0.15)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["received"], result["sent"])

    def test_mapped_ipv4_literal_uses_normalized_ipv4_path(self):
        with peer() as port:
            result = udp_probe("::ffff:127.0.0.1", port, duration=0.3, interval=0.03, drain=0.15)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["target"], "127.0.0.1")

    def test_invalid_and_unbounded_inputs_fail_before_socket_creation(self):
        for options in (
            dict(duration=float("nan")),
            dict(duration=float("inf")),
            dict(interval=0),
            dict(interval=-1),
            dict(drain=11),
            dict(payload_size=23),
            dict(payload_size=1201),
            dict(duration=3600, interval=0.001),
            dict(late_ms=float("nan")),
            dict(port=True),
            dict(host="https://secret@example.invalid/"),
            dict(host="224.0.0.1"),
            dict(host="::"),
        ):
            args = dict(host="127.0.0.1", port=1)
            args.update(options)
            with self.subTest(options=options), patch("traffic_probe.socket.socket") as create:
                with self.assertRaises(ValueError):
                    udp_probe(**args)
                create.assert_not_called()

    def test_cli_success_writes_trace_and_keeps_summary_small(self):
        with tempfile.TemporaryDirectory() as folder, peer() as port:
            path = Path(folder) / "trace.json"
            result = self.command(port, "--trace-file", str(path))
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            summary = json.loads(result.stdout)
            trace = json.loads(path.read_text())
            self.assertNotIn("trace", summary)
            self.assertEqual(summary["run_id"], trace["run_id"])
            self.assertEqual(len(trace["sent"]), summary["sent"])

    def test_cli_loss_returns_one_and_existing_trace_is_not_overwritten(self):
        with peer(lambda _payload: []) as port:
            result = self.command(port)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["status"], "failed")
        with tempfile.TemporaryDirectory() as folder, peer() as port:
            path = Path(folder) / "existing.json"
            path.write_text("keep existing evidence")
            result = self.command(port, "--trace-file", str(path))
            self.assertEqual(result.returncode, 2)
            self.assertEqual(path.read_text(), "keep existing evidence")

    def test_cli_nonfinite_input_returns_two_without_echoing_sensitive_input(self):
        result = self.command(1, "--duration", "nan")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["status"], "error")

    def test_cli_accidental_url_credentials_are_not_echoed_in_error(self):
        result = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).with_name("traffic_probe.py")),
                "https://fixture-user:fixture-secret@example.invalid/",
                "1",
            ],
            capture_output=True,
            text=True,
            timeout=4,
        )
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("fixture-secret", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
