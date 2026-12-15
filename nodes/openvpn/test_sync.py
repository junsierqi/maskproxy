"""Deterministic crash/retry boundaries for the real Linux Agent state machine.

HTTP and nft boundaries are explicit fixtures; native suites prove actual packets.
"""

import copy
import ipaddress
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

if sys.platform == "linux":
    from agent import Agent
    from control import Management
    from firewall import Firewall


def grant(number):
    return dict(
        id=f"{number:032x}",
        user_id="1",
        bytes=1024,
        rate_limit_kbps=1000,
        deadline=time.time() + 30,
        peers=[dict(address="10.78.0.2")],
    )


class KernelFixture:
    def __init__(self):
        self.objects = {}
        self.events = []
        self.before_install = None
        self.after_install = None
        self.on_fence = None
        self.fail_fence = False

    def add(self, g, up=0, down=0):
        key = g["id"]
        self.objects[key] = (g, up, down)

    def snapshot(self):
        return [
            item
            for key, (g, up, down) in self.objects.items()
            for item in (
                {"quota": {"name": "q_" + key, "used": up + down}},
                {"counter": {"name": "u_" + key, "bytes": up}},
                {"counter": {"name": "d_" + key, "bytes": down}},
            )
        ]

    def freeze(self):
        self.events.append("freeze")
        return self.snapshot()

    def quiesce(self):
        self.events.append("fence")
        if self.fail_fence:
            raise RuntimeError("fence unavailable")
        if self.on_fence:
            self.on_fence()

    def reports(self, grants, snapshot):
        return Firewall.reports(self, grants, snapshot)

    def install(self, grants, *, retain=(), snapshot=None):
        if self.before_install:
            self.before_install()
        assert not set(retain).intersection(g["id"] for g in grants)
        self.objects = {key: value for key, value in self.objects.items() if key in retain}
        for g in grants:
            self.add(g)
        self.events.append(("install", [g["id"] for g in grants]))
        if self.after_install:
            self.after_install()
        return {g["id"] for g in grants}


class HttpFixture:
    def __init__(self):
        self.requests = []
        self.answer = None
        self.next_id = 2
        self.receipts = {}

    def call(self, action, request):
        assert action == "sync"
        self.requests.append(copy.deepcopy(request))
        if self.answer:
            return self.answer(request)
        return self.reply(request)

    def reply(self, request):
        if request["request_id"] in self.receipts:
            return copy.deepcopy(self.receipts[request["request_id"]])
        grants = [] if request["stopping"] or not request["sessions"] else [grant(self.next_id)]
        if grants:
            self.next_id += 1
        result = dict(
            device_auth_version=1,
            grants=grants,
            server_time=time.time(),
            sessions=[dict(id=value) for value in request["sessions"]],
        )
        self.receipts[request["request_id"]] = copy.deepcopy(result)
        return result


@unittest.skipUnless(sys.platform == "linux", "Linux Agent and durable journal required")
class SyncTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="maskproxy-sync-")
        self.addCleanup(self.folder.cleanup)
        self.agent = Agent.__new__(Agent)
        a = self.agent
        a.path = Path(self.folder.name) / "node.json"
        a.path.write_text("{}")
        a.state_path = a.path.with_suffix(".json.state")
        a.config = {"endpoint": "vpn.example.invalid:1194"}
        a.instance = "a" * 32
        a.fingerprint = "b" * 64
        a.address = "10.78.0.1/24"
        a.sessions = {"1": "s" * 32}
        a.revoking = {}
        a.closed_sessions = []
        a.daemon_reset = False
        a.deferred_events = []
        a.next_status_at = 0
        a.commands = []
        a.management = type(
            "ManagementFixture", (), {"send": lambda _self, value: a.commands.append(value)}
        )()
        a.firewall = KernelFixture()
        a.manager = HttpFixture()
        a.state = {"instance_id": a.instance, "grants": [grant(1)]}
        a.firewall.add(grant(1), 100, 50)
        a.journal()

    def disk(self):
        return json.loads(self.agent.state_path.read_text())

    def real_management(self):
        local, peer = socket.socketpair()
        self.addCleanup(local.close)
        self.addCleanup(peer.close)
        self.agent.management = Management(local)
        self.agent.address = ipaddress.IPv4Interface("10.78.0.1/24")
        return peer

    def test_revoking_status_poll_is_bounded_and_interleaved_events_survive(self):
        peer = self.real_management()
        peer.settimeout(0.05)
        a = self.agent
        a.revoking = {"1": dict(id="s" * 32, after=time.monotonic())}
        count, finished, failures = [], threading.Event(), []

        def daemon():
            try:
                while not finished.is_set():
                    try:
                        command = peer.recv(100)
                    except TimeoutError:
                        continue
                    if command:
                        self.assertEqual(command, b"status 3\n")
                        count.append(time.monotonic())
                        peer.sendall(
                            b"TITLE\tOpenVPN\nTIME\tnow\t123\n"
                            b">STATE:123,CONNECTED,SUCCESS,\n"
                            b"HEADER\tCLIENT_LIST\tClient ID\nCLIENT_LIST\t1\n"
                            b"HEADER\tROUTING_TABLE\tAddress\nGLOBAL_STATS\tdco_enabled\t0\nEND\n"
                        )
            except BaseException as error:
                failures.append(error)

        worker = threading.Thread(target=daemon)
        worker.start()
        try:
            end = time.monotonic() + 1
            while time.monotonic() < end:
                a.events()
        finally:
            finished.set()
            worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [])
        self.assertGreaterEqual(len(count), 3)
        self.assertLessEqual(len(count), 6)
        self.assertTrue(a.management.ready)
        self.assertIn("1", a.sessions)

    def test_partial_status_defers_blocking_admission_until_snapshot_complete(self):
        peer = self.real_management()
        a = self.agent
        calls = []
        a.manager.call = lambda action, data: (
            calls.append((action, data))
            or dict(address="10.78.0.2", session_id=data["session_id"], device_auth_version=1)
        )
        a.management.request_status()
        peer.recv(100)
        peer.sendall(
            b"TITLE\tOpenVPN\nTIME\tnow\t123\n"
            b">CLIENT:CONNECT,8,0\n>CLIENT:ENV,common_name=profile\n>CLIENT:ENV,END\n"
        )
        a.events()
        self.assertEqual(calls, [])
        self.assertEqual(len(a.deferred_events), 1)
        peer.sendall(
            b"HEADER\tCLIENT_LIST\tClient ID\nHEADER\tROUTING_TABLE\tAddress\n"
            b"GLOBAL_STATS\tdco_enabled\t0\nEND\n"
        )
        a.events()
        self.assertEqual([item[0] for item in calls], ["admit"])
        self.assertIn("8", a.sessions)

    def test_deferred_notification_limit_counts_environment_names_and_framing(self):
        peer = self.real_management()
        a = self.agent
        attempted_actions = []

        def unexpected_http(action, _data):
            attempted_actions.append(action)
            raise AssertionError("HTTP attempted before the complete status snapshot")

        a.manager.call = unexpected_http
        a.management.request_status()
        peer.recv(100)
        rejected = False
        for group in range(16):
            payload = "".join(
                f">CLIENT:CONNECT,{group * 4 + index + 2},0\n"
                f">CLIENT:ENV,{'K' * 8000}=\n>CLIENT:ENV,END\n"
                for index in range(4)
            )
            peer.sendall(payload.encode())
            try:
                a.events()
            except RuntimeError as error:
                self.assertIn("Deferred OpenVPN notification exceeded bound", str(error))
                rejected = True
                break
        self.assertTrue(rejected, "Empty values must not hide large environment names")
        self.assertEqual(attempted_actions, [], "Deferred notifications must not call admission")

    def test_failed_admission_keeps_durable_mapping_and_withdraws_until_actual_absence(self):
        peer = self.real_management()
        a = self.agent
        calls = []

        def lost(action, data):
            self.assertEqual(action, "admit")
            self.assertEqual(self.disk()["sessions"]["8"], data["session_id"])
            calls.append(data)
            raise TimeoutError("accepted reply lost")

        a.manager.call = lost
        peer.sendall(b">CLIENT:CONNECT,8,0\n>CLIENT:ENV,END\n")
        a.events()
        self.assertIn("8", a.revoking)
        self.assertEqual(a.sessions["8"], calls[0]["session_id"])
        a.request()
        self.assertNotIn(calls[0]["session_id"], a.state["pending"]["sessions"])

    def test_switch_fence_must_finish_before_application_ack_is_published(self):
        a = self.agent
        a.manager.answer = lambda request: (
            a.manager.reply(request) | {"switch_fences": [dict(switch_id="f" * 32)]}
        )

        def fence():
            self.assertNotIn("applied_request_id", self.disk())

        a.firewall.on_fence = fence
        a.exchange()
        self.assertIn("fence", a.firewall.events)
        self.assertIn("applied_request_id", self.disk())

    def test_failed_switch_fence_never_acknowledges_application(self):
        a = self.agent
        a.manager.answer = lambda request: (
            a.manager.reply(request) | {"switch_fences": [dict(switch_id="f" * 32)]}
        )
        a.firewall.fail_fence = True
        with self.assertRaises(RuntimeError):
            a.exchange()
        self.assertNotIn("applied_request_id", self.disk())

    def test_unacknowledged_closure_backlog_is_durable_bounded_and_stops_admission(self):
        peer = self.real_management()
        a = self.agent
        a.closure_limit = 4  # Same production path, small explicit failure fixture.
        a.sessions = {str(cid): f"{cid:032x}" for cid in range(1, 7)}
        a.revoking = {cid: dict(id=sid, after=0) for cid, sid in a.sessions.items()}
        a.request()  # Immutable unacknowledged control payload remains durable.
        pending = copy.deepcopy(self.disk()["pending"])
        a.management.request_status()
        peer.recv(100)
        peer.sendall(
            b"TITLE\tOpenVPN\nTIME\tnow\t123\nHEADER\tCLIENT_LIST\tClient ID\n"
            b"HEADER\tROUTING_TABLE\tAddress\nGLOBAL_STATS\tdco_enabled\t0\nEND\n"
        )
        with self.assertRaisesRegex(RuntimeError, "backlog full"):
            a.events()
        self.assertEqual(len(a.closed_sessions), 4)
        self.assertEqual(len(self.disk()["closed_sessions"]), 4)
        self.assertEqual(self.disk()["pending"], pending)
        for _ in range(5):
            with self.assertRaisesRegex(RuntimeError, "backlog full"):
                a.events()
        self.assertEqual(len(self.disk()["closed_sessions"]), 4)
        self.assertFalse(any(isinstance(event, tuple) for event in a.firewall.events))

    def test_current_escrow_stays_live_and_only_retired_usage_is_settled(self):
        a = self.agent

        def check_prepared():
            saved = self.disk()
            self.assertEqual(saved["grants"][0]["id"], grant(2)["id"])
            self.assertEqual(saved["retired_grants"][0]["id"], grant(1)["id"])
            self.assertIn(grant(2)["id"], saved["uninstalled_ids"])

        a.firewall.before_install = check_prepared
        # A pre-swap packet finishes before the explicit RCU fence returns.
        a.firewall.on_fence = lambda: a.firewall.add(grant(1), 120, 55)
        a.sync()
        self.assertNotIn("freeze", a.firewall.events)
        self.assertEqual(a.manager.requests[0]["settlements"], [])
        self.assertIn(grant(1)["id"], a.firewall.objects)
        self.assertNotIn(grant(2)["id"], self.disk()["uninstalled_ids"])
        a.firewall.before_install = None
        a.firewall.on_fence = None
        settled = a.manager.requests[1]["settlements"]
        self.assertEqual(
            settled,
            [dict(id=grant(1)["id"], upload_bytes=120, download_bytes=55, unconfirmed_bytes=0)],
        )
        self.assertEqual(a.manager.requests[1]["sessions"], [])
        self.assertEqual(a.commands, [], "Empty settlement response is not a policy revocation")
        self.assertNotIn("freeze", a.firewall.events)
        a.sync()
        self.assertNotIn(grant(1)["id"], a.firewall.objects)
        self.assertIn(grant(2)["id"], a.firewall.objects)

    def test_lost_http_response_retries_exact_payload_without_settling_current(self):
        a = self.agent

        def lost(request):
            a.manager.reply(request)  # The server commits before its response disappears.
            raise TimeoutError("committed response lost")

        a.manager.answer = lost
        with self.assertRaises(TimeoutError):
            a.sync()
        saved = copy.deepcopy(self.disk()["pending"])
        a.manager.answer = None
        a.sync()
        self.assertEqual(a.manager.requests[0], a.manager.requests[1])
        self.assertEqual(saved, a.manager.requests[1])
        self.assertEqual(saved["settlements"], [])

    def test_crash_after_preinstall_journal_recovers_expected_absent_successor(self):
        a = self.agent

        def fail():
            raise RuntimeError("crash before atomic swap")

        a.firewall.before_install = fail
        with self.assertRaises(RuntimeError):
            a.sync()
        a.state = self.disk()
        a.recover()
        reports = {r["id"]: r for r in self.disk()["recovered_reports"]}
        self.assertEqual(reports[grant(1)["id"]]["upload_bytes"], 100)
        self.assertEqual(reports[grant(2)["id"]]["upload_bytes"], 0)
        self.assertEqual(self.disk()["grants"], [])

    def test_crash_after_swap_before_final_journal_uses_real_successor_counters(self):
        a = self.agent
        original = a.journal
        calls = 0

        def crash():
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("final journal write failed")
            original()

        a.journal = crash
        a.firewall.after_install = lambda: a.firewall.add(grant(2), 40, 25)
        with self.assertRaises(OSError):
            a.sync()
        a.journal = original
        a.state = self.disk()
        a.recover()
        reports = {r["id"]: r for r in self.disk()["recovered_reports"]}
        self.assertEqual(reports[grant(2)["id"]]["upload_bytes"], 40)
        self.assertEqual(reports[grant(2)["id"]]["download_bytes"], 25)
        self.assertEqual(reports[grant(1)["id"]]["upload_bytes"], 100)

    def test_stale_reply_is_journaled_but_never_installed_or_blindly_refunded(self):
        a = self.agent
        a.manager.answer = lambda request: dict(
            grants=[grant(2)],
            server_time=time.time() - 10,
            sessions=[dict(id="s" * 32)],
            device_auth_version=1,
        )
        with self.assertRaisesRegex(RuntimeError, "clock/replay"):
            a.sync()
        self.assertFalse(any(isinstance(event, tuple) for event in a.firewall.events))
        self.assertIn(grant(2)["id"], self.disk()["uninstalled_ids"])
        a.recover()
        reports = {r["id"]: r for r in self.disk()["recovered_reports"]}
        self.assertEqual(reports[grant(2)["id"]]["upload_bytes"], 0)
        self.assertEqual(reports[grant(1)["id"]]["upload_bytes"], 100)

    def test_missing_installed_or_partial_successor_objects_refuse_refund(self):
        a = self.agent
        a.firewall.objects = {}
        with self.assertRaisesRegex(RuntimeError, "unsafe refund"):
            a.recover()
        self.assertEqual(self.disk()["grants"][0]["id"], grant(1)["id"])
        a.state["uninstalled_ids"] = [grant(1)["id"]]
        with self.assertRaisesRegex(RuntimeError, "unsafe refund"):
            a.collect([grant(1)], [{"counter": {"name": "u_" + grant(1)["id"], "bytes": 10}}])

    def test_fence_failure_prevents_refundable_snapshot_and_http(self):
        a = self.agent
        a.state["retired_grants"] = [grant(7)]
        a.firewall.add(grant(7), 10, 20)
        a.firewall.fail_fence = True
        with self.assertRaisesRegex(RuntimeError, "fence unavailable"):
            a.sync()
        self.assertEqual(a.manager.requests, [])
        self.assertIn("freeze", a.firewall.events)
        self.assertEqual(a.state["retired_grants"][0]["id"], grant(7)["id"])

    def test_fully_reserved_tail_is_reconciled_immediately_without_sleep_or_carry(self):
        a = self.agent
        calls = 0

        def tail(request):
            nonlocal calls
            calls += 1
            return dict(
                device_auth_version=1,
                grants=[] if calls == 1 else [grant(2)],
                server_time=time.time(),
                sessions=[dict(id="s" * 32)],
            )

        a.manager.answer = tail
        start = time.monotonic()
        a.sync()
        self.assertLess(time.monotonic() - start, 1)
        self.assertEqual(calls, 2)
        reports = a.manager.requests[1]["settlements"]
        self.assertEqual(reports[0]["id"], grant(1)["id"])
        self.assertEqual(reports[0]["upload_bytes"] + reports[0]["download_bytes"], 150)
        self.assertEqual(a.state["grants"][0]["id"], grant(2)["id"])
        self.assertIn("freeze", a.firewall.events)

    def test_legacy_manager_cannot_activate_policy_without_device_auth_contract(self):
        a = self.agent

        def legacy(request):
            result = a.manager.reply(request)
            result.pop("device_auth_version")
            return result

        a.manager.answer = legacy
        with self.assertRaisesRegex(RuntimeError, "does not enforce device"):
            a.sync()
        self.assertFalse(any(isinstance(event, tuple) for event in a.firewall.events))
        self.assertIn("freeze", a.firewall.events)
        self.assertIn(grant(2)["id"], self.disk()["uninstalled_ids"])

    def test_stop_replays_pending_normal_exactly_then_drains_bounded_batches(self):
        a = self.agent
        a.state["recovered_reports"] = [
            dict(id=f"{n:032x}", upload_bytes=1, download_bytes=2, unconfirmed_bytes=0)
            for n in range(1000, 1600)
        ]
        a.request()
        pending = copy.deepcopy(a.state["pending"])
        a.sync(stopping=True)
        self.assertEqual(a.manager.requests[0], pending)
        self.assertFalse(pending["stopping"])
        self.assertTrue(all(r["stopping"] for r in a.manager.requests[1:]))
        self.assertTrue(all(len(r["settlements"]) <= 256 for r in a.manager.requests))
        self.assertTrue(all(len(json.dumps(r).encode()) < 256 * 1024 for r in a.manager.requests))
        reports = [r for req in a.manager.requests for r in req["settlements"]]
        self.assertEqual(len({r["id"] for r in reports}), 602)
        self.assertEqual(len(reports), 602)
        self.assertEqual(a.state["grants"], [])
        self.assertEqual(a.state["retired_grants"], [])
        self.assertEqual(a.state["recovered_reports"], [])
        self.assertEqual(a.firewall.events[-1], ("install", []))
        self.assertFalse(any(isinstance(e, tuple) and e[1] for e in a.firewall.events))

    def test_recovery_preserves_pending_exact_then_durable_values_over_snapshot(self):
        a = self.agent
        pending_report = dict(id=grant(1)["id"], upload_bytes=80, download_bytes=20)
        a.state["pending"] = {"request_id": "c" * 32, "settlements": [pending_report]}
        a.state["recovered_reports"] = [
            dict(id=grant(1)["id"], upload_bytes=50, download_bytes=10),
            dict(id=grant(7)["id"], upload_bytes=30, download_bytes=40),
        ]
        a.state["retired_grants"] = [grant(7)]
        a.firewall.add(grant(7), 31, 41)
        a.recover()
        saved = self.disk()
        self.assertEqual(saved["pending"]["settlements"], [pending_report])
        self.assertEqual(
            saved["recovered_reports"],
            [dict(id=grant(7)["id"], upload_bytes=30, download_bytes=40)],
        )

    def test_crash_before_reply_journal_replays_receipt_and_keeps_recovered_current(self):
        a = self.agent
        original = a.journal
        calls = 0

        def fail_reply():
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("reply journal failed")
            original()

        a.journal = fail_reply
        with self.assertRaises(OSError):
            a.sync()
        pending = self.disk()["pending"]
        a.journal = original
        a.state = self.disk()
        a.recover()
        a.sync()
        self.assertEqual(a.manager.requests[-2], pending)
        self.assertEqual(a.manager.requests[-1]["settlements"][0]["id"], grant(1)["id"])
        self.assertEqual(a.manager.requests[-1]["settlements"][0]["upload_bytes"], 100)
        self.assertEqual(a.state["recovered_reports"], [])

    def test_expired_successor_not_created_keeps_never_installed_marker(self):
        a = self.agent

        def skipped(grants, **kwargs):
            return set()

        a.firewall.install = skipped
        a.sync()
        self.assertIn(grant(2)["id"], self.disk()["uninstalled_ids"])
        a.recover()
        reports = {r["id"]: r for r in a.state["recovered_reports"]}
        self.assertEqual(reports[grant(2)["id"]]["upload_bytes"], 0)

    def test_real_firewall_skipped_deadline_returns_no_installed_identity(self):
        fw = Firewall("mpov0", "eth0", "10.78.0.0/24")
        fw.snapshot = lambda: []
        scripts = []
        fw.apply = scripts.append
        expired = grant(8)
        expired["deadline"] = time.time() - 1
        self.assertEqual(fw.install([expired]), set())
        self.assertNotIn("q_" + expired["id"], scripts[0])

    def test_fresh_previous_instance_receipt_cannot_activate_or_acknowledge_registration(self):
        a = self.agent
        a.request()
        pending = copy.deepcopy(a.state["pending"])
        a.manager.reply(pending)
        a.instance = "e" * 32
        a.sessions = {}
        a.recover()
        with self.assertRaisesRegex(RuntimeError, "previous instance"):
            a.sync()
        self.assertNotIn("applied_request_id", a.state)
        self.assertFalse(any(isinstance(event, tuple) for event in a.firewall.events))
        self.assertIn(grant(2)["id"], self.disk()["uninstalled_ids"])
        # A subsequent request must register the fresh identity, not replay the old body.
        a.sync()
        self.assertEqual(a.manager.requests[-1]["instance_id"], a.instance)

    def test_settlement_response_loss_retries_without_resetting_current_quota(self):
        a = self.agent
        failed = False

        def answer(request):
            nonlocal failed
            result = a.manager.reply(request)
            if not request["sessions"] and not request["stopping"] and not failed:
                failed = True
                raise TimeoutError("settlement committed response lost")
            return result

        a.manager.answer = answer
        with self.assertRaises(TimeoutError):
            a.sync()
        saved = self.disk()
        self.assertEqual(saved["pending_kind"], "settlement_only")
        self.assertEqual(saved["grants"][0]["id"], grant(2)["id"])
        a.firewall.add(grant(2), 40, 50)
        a.manager.answer = None
        a.sync()
        self.assertEqual(a.manager.requests[1], a.manager.requests[2])
        self.assertEqual(a.manager.requests[3]["settlements"], [])
        final = a.manager.requests[4]["settlements"]
        self.assertEqual(
            final,
            [dict(id=grant(2)["id"], upload_bytes=40, download_bytes=50, unconfirmed_bytes=0)],
        )
        installs = [event[1] for event in a.firewall.events if isinstance(event, tuple)]
        self.assertEqual(installs, [[grant(2)["id"]], [grant(3)["id"]]])
        self.assertNotIn("pending", a.state)

    def test_shutdown_drains_pending_settlement_without_reinstalling_grant(self):
        a = self.agent

        def answer(request):
            result = a.manager.reply(request)
            if not request["sessions"] and not request["stopping"]:
                raise TimeoutError("settlement response lost")
            return result

        a.manager.answer = answer
        with self.assertRaises(TimeoutError):
            a.sync()
        pending = copy.deepcopy(a.state["pending"])
        a.manager.answer = None
        a.sync(stopping=True)
        self.assertEqual(a.manager.requests[2], pending)
        self.assertTrue(all(r["stopping"] for r in a.manager.requests[3:]))
        self.assertEqual(a.state["grants"], [])
        installs = [event[1] for event in a.firewall.events if isinstance(event, tuple)]
        self.assertEqual(installs, [[grant(2)["id"]], []])


if __name__ == "__main__":
    unittest.main(verbosity=2)
