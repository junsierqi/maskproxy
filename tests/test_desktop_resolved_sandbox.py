"""Safe project-native models; actual private services require the explicit root CLI."""

import copy
import io
import json
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import desktop_resolved_sandbox as module


class ContextFixtures:
    def context(self):
        return dict(
            directory="/opt/owned/resolved-private",
            helper="/opt/owned/inactive-helper",
            mode="guardian-self-test",
            parent={name: [5, n] for name, n in zip(module.NAMES, (1, 2, 3), strict=True)},
            token="a" * 32,
            uid=991,
            gid=991,
        )

    def ready(self):
        return dict(
            token="a" * 32,
            namespaces={
                name: [5, n] for name, n in zip(module.NAMES, (101, 102, 103), strict=True)
            },
            pid=1,
            uid=0,
        )

    def birth(self, *, pid=123, executable="/usr/bin/python3.12"):
        return dict(pid=pid, boot="b" * 32, start="12345", owner="0", executable=executable)


class ValidationTests(ContextFixtures, unittest.TestCase):
    def test_unapproved_helper_length_and_same_length_unknown_bytes_are_rejected(self):
        source = MagicMock()
        for content in (b"", b"x" * 7197, b"x" * 7198, b"x" * 7199):
            source.read_bytes.return_value = content
            with (
                patch.object(module, "trusted_source", return_value=source),
                self.assertRaises(ValueError),
            ):
                module.require_helper("/opt/owned/helper")

    def test_outside_route_dns_link_namespace_or_mount_change_cannot_report_success(self):
        before = dict(
            observed=1.0,
            routes=[],
            dns="a",
            link="stub",
            namespaces=self.ready()["namespaces"],
            mountinfo="b",
            refreshable=[],
        )
        module.require_outside_preserved(before, dict(before, observed=2.0))
        for field, changed in (
            ("routes", [dict(dst="192.0.2.0/24", dev="unknown")]),
            ("dns", "changed"),
            ("link", None),
            ("namespaces", {}),
            ("mountinfo", "changed"),
            ("observed", float("nan")),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                module.require_outside_preserved(before, dict(before, **{field: changed}))

    def test_link_object_uses_systemd_leading_digit_escape_and_rejects_invalid_indices(self):
        for index, suffix in ((1, "_31"), (2, "_32"), (12, "_312"), (2147483647, "_32147483647")):
            self.assertEqual(module.link_path(index), module.OBJECT + "/link/" + suffix)
        for index in (True, False, 0, -1, 2**31, "2", None):
            with self.subTest(index=index), self.assertRaises(ValueError):
                module.link_path(index)

    def test_context_accepts_only_fixed_modes_and_complete_typed_positive_identities(self):
        source = self.context()
        self.assertEqual(module.validate(source), source)
        for field, value in (
            ("directory", "/etc/../owned"),
            ("directory", "relative"),
            ("directory", "//host/share"),
            ("directory", "C:\\outside"),
            ("helper", "/bad path"),
            ("helper", "/bad\0path"),
            ("mode", "host-service"),
            ("mode", []),
            ("token", "x" * 32),
            ("token", 1),
            ("uid", 0),
            ("gid", True),
            ("uid", 2**31),
            ("parent", {"mnt": [5, 1], "net": [5, 2]}),
        ):
            candidate = copy.deepcopy(source)
            candidate[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                module.validate(candidate)
        with self.assertRaises(ValueError):
            module.validate(dict(source, command=["unapproved"]))

    def test_every_namespace_must_change_before_ready_can_authorize_effects(self):
        context, ready = self.context(), self.ready()
        self.assertEqual(module.ready_check(context, ready), ready["namespaces"])
        for name in module.NAMES:
            candidate = copy.deepcopy(ready)
            candidate["namespaces"][name] = context["parent"][name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                module.ready_check(context, candidate)
        for name, value in (
            ("pid", 2),
            ("pid", True),
            ("uid", 991),
            ("uid", False),
            ("token", "c" * 32),
        ):
            candidate = copy.deepcopy(ready)
            candidate[name] = value
            with self.assertRaises(ValueError):
                module.ready_check(context, candidate)

    def test_ack_requires_exact_token_namespace_and_root_python_birth(self):
        context, ready = self.context(), self.ready()
        ack = dict(ready=ready, birth=self.birth())
        module.acknowledgment(context, ready, ack, "/usr/bin/python3.12")
        for field, value in (
            ("pid", 1),
            ("pid", True),
            ("owner", "991"),
            ("boot", "invalid"),
            ("start", "0"),
            ("executable", "/bin/foreign"),
        ):
            candidate = copy.deepcopy(ack)
            candidate["birth"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                module.acknowledgment(context, ready, candidate, "/usr/bin/python3.12")
        candidate = copy.deepcopy(ack)
        candidate["ready"]["token"] = "c" * 32
        with self.assertRaises(ValueError):
            module.acknowledgment(context, ready, candidate, "/usr/bin/python3.12")

    def test_nonlinux_entries_refuse_before_any_path_probe_or_resource_creation(self):
        context = self.context()
        with (
            patch.object(module.sys, "platform", "win32"),
            patch.object(module.Path, "lstat") as stat,
            patch.object(module.Path, "open") as opened,
        ):
            for action in (
                lambda: module.run(context["directory"], context["helper"], context["mode"]),
                lambda: module.init(context),
                lambda: module.drop_child(context),
                lambda: module.dns_echo(dict(context=context, name="test")),
            ):
                with self.assertRaises(ValueError):
                    action()
            stat.assert_not_called()
            opened.assert_not_called()

    def test_namespace_bool_missing_duplicate_shape_and_unbounded_identity_refuse(self):
        for value in (
            None,
            [],
            {"mnt": [5, 1]},
            {name: [5, True] for name in module.NAMES},
            {name: [5, 2**64] for name in module.NAMES},
            {name: (5, 1) for name in module.NAMES},
        ):
            with self.assertRaises(ValueError):
                module.namespace_values(value)


class PinTests(ContextFixtures, unittest.TestCase):
    def references(self, birth):
        outer = MagicMock()
        outer.identity, outer.exited.return_value = birth, False
        outer.__enter__.return_value = outer
        outer.__exit__.return_value = False
        init = MagicMock()
        init.identity, init.exited.return_value = self.birth(), False
        return outer, init

    class Path:
        raw = b"123 "

        def __init__(self, *_parts):
            pass

        def open(self, *_args, **_kwargs):
            return io.BytesIO(self.raw)

        def resolve(self, **_kwargs):
            return self

        def __str__(self):
            return "/usr/bin/python3.12"

    def test_second_namespace_fd_mismatch_closes_only_opened_handles_before_ack(self):
        birth = self.birth(pid=11, executable="/usr/bin/unshare")
        outer, init = self.references(birth)
        with (
            patch.object(module, "ProcessReference", side_effect=[outer, init]),
            patch.object(module, "Path", self.Path),
            patch.object(module.os, "open", side_effect=[3, 4]) as opened,
            patch.object(module.os, "O_CLOEXEC", 0x80000, create=True),
            patch.object(
                module.os,
                "fstat",
                side_effect=[
                    SimpleNamespace(st_dev=5, st_ino=101),
                    SimpleNamespace(st_dev=5, st_ino=999),
                ],
            ),
            patch.object(module.os, "close") as closed,
            patch.object(module.routed, "private_json") as published,
        ):
            with self.assertRaises(ValueError):
                module.pin_init(SimpleNamespace(pid=11), birth, self.ready())
            self.assertEqual(opened.call_count, 2)
            self.assertEqual([item.args[0] for item in closed.call_args_list], [3, 4])
            init.close.assert_called_once()
            published.assert_not_called()

    def test_multiple_children_or_changed_parent_birth_never_guesses_a_pid(self):
        birth = self.birth(pid=11, executable="/usr/bin/unshare")
        outer, _init = self.references(birth)
        with (
            patch.object(module, "ProcessReference", return_value=outer) as references,
            patch.object(module, "Path", self.Path),
            patch.object(self.Path, "raw", b"123 124 "),
            patch.object(module.os, "open") as opened,
        ):
            with self.assertRaises(ValueError):
                module.pin_init(SimpleNamespace(pid=11), birth, self.ready())
            self.assertEqual(references.call_count, 1)
            opened.assert_not_called()
        outer.identity = dict(birth, start="999")
        with (
            patch.object(module, "ProcessReference", return_value=outer),
            patch.object(self.Path, "open") as lookup,
            patch.object(module, "Path", self.Path),
        ):
            with self.assertRaises(ValueError):
                module.pin_init(SimpleNamespace(pid=11), birth, self.ready())
            lookup.assert_not_called()


class DnsTests(unittest.TestCase):
    name = "resolved-" + "a" * 32 + ".maskproxy.test"

    def test_exact_one_name_a_query_and_bounded_opt_are_answered_without_external_lookup(self):
        query = module.query_packet(self.name, 123)
        reply = module.answer_packet(query, self.name)
        self.assertEqual(struct.unpack("!6H", reply[:12]), (123, 0x8180, 1, 1, 0, 0))
        self.assertEqual(reply[-4:], b"\xc6\x12\0\x09")
        opt_query = (
            query[:10] + b"\0\x01" + query[12:] + b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
        )
        opt_reply = module.answer_packet(opt_query, self.name)
        self.assertEqual(struct.unpack("!6H", opt_reply[:12])[-1], 1)
        self.assertLessEqual(len(opt_reply), 512)

    def test_other_names_types_compression_extra_records_and_overflow_never_resolve(self):
        query = module.query_packet(self.name, 123)
        cases = (
            b"",
            query + b"trailing",
            b"x" * 513,
            query[:2] + b"\x81\0" + query[4:],
            query[:4] + b"\0\x02" + query[6:],
            query[:-4] + b"\0\x1c\0\x01",
            query[:12] + b"\xc0\x0c" + query[-4:],
            module.query_packet("foreign.maskproxy.test", 123),
        )
        for candidate in cases:
            with self.assertRaises(ValueError):
                module.answer_packet(candidate, self.name)

    def test_malformed_or_excess_opt_options_cannot_expand_parser_work(self):
        query = module.query_packet(self.name, 123)
        for options in (
            b"x",
            struct.pack("!HH", 10, 1) + b"x",
            b"".join(struct.pack("!HH", 12, 0) for _ in range(9)),
            struct.pack("!HH", 12, 129) + b"x" * 129,
        ):
            packet = (
                query[:10]
                + b"\0\x01"
                + query[12:]
                + b"\0"
                + struct.pack("!HHIH", 41, 1232, 0, len(options))
                + options
            )
            with self.assertRaises(ValueError):
                module.answer_packet(packet, self.name)


class LiveFrameTests(unittest.TestCase):
    def test_live_child_frame_retires_real_fd_instead_of_only_text_wrapper(self):
        stream = MagicMock()
        stream.fileno.return_value = 42
        with (
            patch.object(module.sys, "stdout", stream),
            patch.object(module.os, "write", return_value=len(b'{"uid": 991}\n')) as write,
            patch.object(module.os, "close") as close,
        ):
            module.live_frame({"uid": 991})
            self.assertEqual(write.call_args.args, (42, b'{"uid": 991}\n'))
            close.assert_called_once_with(42)
            stream.close.assert_not_called()

    def test_partial_frame_write_still_closes_owned_fd_and_never_reports_success(self):
        stream = MagicMock()
        stream.fileno.return_value = 42
        with (
            patch.object(module.sys, "stdout", stream),
            patch.object(module.os, "write", return_value=1),
            patch.object(module.os, "close") as close,
        ):
            with self.assertRaises(ValueError):
                module.live_frame({"uid": 991})
            close.assert_called_once_with(42)


class RetirementTests(unittest.TestCase):
    def test_kernel_init_exit_is_observed_before_namespace_empty_barrier(self):
        events = []
        owner = SimpleNamespace(closed=False)

        def close():
            events.append("owner-close")
            owner.closed = True

        owner.close = close
        reference = MagicMock()
        values = iter((False, False, True))

        def exited():
            value = next(values)
            events.append(value)
            return value

        reference.exited.side_effect = exited
        with (
            patch.object(module.time, "monotonic", side_effect=(0.0, 0.0, 0.01, 0.02)),
            patch.object(module.time, "sleep"),
            patch.object(module, "namespace_empty", side_effect=lambda _ns: events.append("empty")),
        ):
            observed = module.retire(owner, reference, {"sentinel": True})
        self.assertFalse(observed["init_exited_at_direct_close"])
        self.assertEqual(events, ["owner-close", False, False, True, "empty"])
        reference.close.assert_not_called()

    def test_live_init_timeout_never_releases_reference_or_claims_empty(self):
        owner = SimpleNamespace(closed=True, close=MagicMock())
        reference = MagicMock()
        reference.exited.return_value = False
        with (
            patch.object(module.time, "monotonic", side_effect=(0.0, 5.0)),
            patch.object(module, "namespace_empty") as empty,
            patch.object(module.os, "close") as closed,
            self.assertRaises(ValueError),
        ):
            module.retire(owner, reference, {"sentinel": True})
        empty.assert_not_called()
        closed.assert_not_called()
        reference.close.assert_not_called()

    def test_returning_close_without_closed_state_is_not_retirement(self):
        owner = SimpleNamespace(closed=False, close=MagicMock())
        reference = MagicMock()
        with patch.object(module, "namespace_empty") as empty, self.assertRaises(ValueError):
            module.retire(owner, reference, {"sentinel": True})
        empty.assert_not_called()
        reference.exited.assert_not_called()

    def test_truthy_unknown_init_result_is_not_exit_proof(self):
        owner = SimpleNamespace(closed=True, close=MagicMock())
        reference = MagicMock()
        reference.exited.return_value = 1
        with patch.object(module, "namespace_empty") as empty, self.assertRaises(ValueError):
            module.retire(owner, reference, {"sentinel": True})
        empty.assert_not_called()


class DaemonTests(unittest.TestCase):
    def test_closed_owned_daemon_is_not_drained_or_signaled_twice(self):
        daemon = module.Daemon.__new__(module.Daemon)
        daemon.owner = SimpleNamespace(closed=True, close=MagicMock())
        daemon.drain = MagicMock()
        daemon.close()
        daemon.drain.assert_not_called()
        daemon.owner.close.assert_not_called()

    def test_excess_console_output_stops_reads_before_unbounded_capture(self):
        daemon = module.Daemon.__new__(module.Daemon)
        daemon.owner = MagicMock()
        daemon.output = bytearray()
        with patch.object(module.os, "read", return_value=b"x" * 4096) as read:
            with self.assertRaises(ValueError):
                daemon.drain()
        self.assertEqual(read.call_count, 33)
        self.assertEqual(len(daemon.output), 128 * 1024 + 4096)
        daemon.owner.poll.assert_not_called()


class PendingRequestTests(unittest.TestCase):
    def frame(self, marker=False):
        return dict(
            type="method_call",
            endian="l",
            flags=4,
            version=1,
            cookie=2,
            **{"timestamp-realtime": 1234567},
            sender=":1.4",
            destination="org.freedesktop.DBus" if marker else module.SERVICE,
            path="/org/freedesktop/DBus" if marker else module.OBJECT,
            interface="org.freedesktop.DBus" if marker else module.SERVICE + ".Manager",
            member="GetId" if marker else "SetLinkDNS",
            payload={"type": "", "data": []}
            if marker
            else {"type": "ia(iay)", "data": [2, [[2, [198, 18, 0, 2]]]]},
        )

    def wire(self, frame):
        return json.dumps(frame).encode("ascii") + b"\n"

    def test_monitor_accepts_only_complete_marker_and_exact_typed_setter_frames(self):
        marker, setter = self.frame(True), self.frame()
        self.assertEqual(
            module.monitor_frames(self.wire(marker) + self.wire(setter), 2),
            [("marker", marker), ("setter", setter)],
        )
        self.assertEqual(module.monitor_frames(self.wire(setter)[:-1], 2), [])
        changed = copy.deepcopy(setter)
        changed["payload"]["data"][1][0][1][2] = False
        with self.assertRaises(ValueError):
            module.monitor_frames(self.wire(changed), 2)

    def test_unknown_or_malformed_monitor_data_cannot_authorize_a_signal(self):
        original = self.frame()
        for field, value in (
            ("endian", []),
            ("flags", True),
            ("cookie", 0),
            ("sender", "invented"),
            ("path", "/foreign"),
            ("member", "RevertLink"),
            ("payload", {}),
            ("extra", 1),
        ):
            changed = dict(original, **{field: value})
            with self.subTest(field=field), self.assertRaises(ValueError):
                module.monitor_frames(self.wire(changed), 2)
        for raw in (b"x\n", b"x" * 16385, self.wire(original) * 17, b'{"a":1,"a":2}\n'):
            with self.assertRaises((ValueError, module.ClientError)):
                module.monitor_frames(raw, 2)

    def test_bus_pid_must_match_exact_live_owned_caller(self):
        frame = self.frame()
        module.caller_matches(frame, 7, 7)
        for pid, observed in ((7, 8), (7, True), (True, 7), (1, 1), (0, 0)):
            with self.assertRaises(ValueError):
                module.caller_matches(frame, pid, observed)

    def test_only_live_unreaped_owned_daemon_can_receive_fixed_stop_or_continue(self):
        daemon = module.Daemon.__new__(module.Daemon)
        daemon.owner = SimpleNamespace(
            closed=False, poll=MagicMock(return_value=None), process=SimpleNamespace(pid=7)
        )
        with (
            patch.object(module, "signal", SimpleNamespace(SIGSTOP=19, SIGCONT=18)),
            patch.object(module.os, "kill") as kill,
        ):
            module.signal_owned_daemon(daemon, 19)
            kill.assert_called_once_with(7, 19)
            kill.reset_mock()
            for closed, status, signum in ((True, None, 19), (False, 0, 19), (False, None, 9)):
                daemon.owner.closed = closed
                daemon.owner.poll.return_value = status
                with self.assertRaises(ValueError):
                    module.signal_owned_daemon(daemon, signum)
            kill.assert_not_called()

    def test_caller_constructor_failure_resumes_owned_service_and_preserves_original_error(self):
        error = RuntimeError("owned caller startup failure")
        monitor = SimpleNamespace(output=bytearray(self.wire(self.frame(True))), drain=MagicMock())
        resolved = SimpleNamespace(owner=SimpleNamespace(process=SimpleNamespace(pid=7)))
        os_model = SimpleNamespace(
            P_PID=1,
            WSTOPPED=2,
            WNOHANG=4,
            WNOWAIT=8,
            CLD_STOPPED=5,
            waitid=MagicMock(return_value=SimpleNamespace(si_pid=7, si_code=5, si_status=19)),
        )
        with (
            patch.object(module, "Daemon", side_effect=[monitor, error]),
            patch.object(module, "dbus", return_value="private-id"),
            patch.object(module, "signal", SimpleNamespace(SIGSTOP=19, SIGCONT=18)),
            patch.object(module, "os", os_model),
            patch.object(module, "signal_owned_daemon") as send,
            patch.object(module.routed, "private_json"),
            self.assertRaises(RuntimeError) as caught,
        ):
            module.pending_request(module.Path("/private"), {}, resolved, 2, "/link", {}, [])
        self.assertIs(caught.exception, error)
        self.assertEqual(
            [call.args for call in send.call_args_list], [(resolved, 19), (resolved, 18)]
        )


if __name__ == "__main__":
    unittest.main()
