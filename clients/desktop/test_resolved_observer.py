"""Project-native observation models; actual service tests use explicit root fixture."""

import copy
import json
import os
import socket
import stat
import struct
import sys
import time
import unittest
from contextlib import ExitStack, contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from maskproxy_device import resolved_observer as module
from maskproxy_device.errors import ClientError
from test_resolved_contract import raw, view, wire_fields


def observation():
    return dict(
        v=1,
        backend="linux-systemd-resolved",
        caller=dict(mnt=[5, 101], net=[5, 102]),
        bus=dict(
            id="b" * 32, unique=":1.7", socket=[5, 100, 0, 0, stat.S_IFSOCK | 0o666, 1, 0, 100, 100]
        ),
        service=dict(
            identity=dict(
                pid=7,
                owner="991",
                boot="b" * 32,
                start="123",
                executable=module.EXECUTABLE.as_posix(),
            ),
            namespaces=dict(mnt=[5, 201], net=[5, 102]),
            executable=dict(
                sha256="c" * 64, metadata=[5, 103, 0, 0, stat.S_IFREG | 0o755, 1, 100, 100, 100]
            ),
        ),
        interfaces={module.OBJECT + "/link/_32": "qa-dns0"},
        configured=module.resolved_contract.encode_view(view()).decode("ascii"),
    )


def tree():
    return (
        "\n".join(
            [
                "/",
                "/org",
                "/org/freedesktop",
                "/org/freedesktop/LogControl1",
                module.OBJECT,
                module.OBJECT + "/dnssd",
                module.OBJECT + "/link",
                module.OBJECT + "/link/_31",
                module.OBJECT + "/link/_32",
            ]
        )
        + "\n"
    ).encode("ascii")


def metadata(**changes):
    values = dict(
        st_dev=5,
        st_ino=10,
        st_uid=0,
        st_gid=0,
        st_mode=stat.S_IFREG | 0o644,
        st_nlink=1,
        st_size=3,
        st_mtime_ns=100,
        st_ctime_ns=100,
    )
    return SimpleNamespace(**dict(values, **changes))


class ObservationTests(unittest.TestCase):
    @contextmanager
    def model(self):
        sample = view()
        owner = (":1.7", 7, 991)
        identity = dict(
            pid=7, owner="991", boot="b" * 32, start="123", executable=module.EXECUTABLE.as_posix()
        )
        caller = dict(mnt=[5, 101], net=[5, 102])
        service = dict(mnt=[5, 201], net=[5, 102])
        layout = dict(link="../run/systemd/resolve/stub-resolv.conf", metadata=[1])
        sweep = (sample, {module.OBJECT + "/link/_32": "qa-dns0"}, layout)
        handles = MagicMock()
        handles.__enter__.return_value = handles
        handles.open.side_effect = [20, 21, 22]
        handles.__exit__.return_value = False
        poller = MagicMock()
        poller.poll.return_value = []
        with ExitStack() as stack:
            stack.enter_context(patch.object(module.sys, "platform", "linux"))
            stack.enter_context(patch.object(module.os, "geteuid", return_value=0, create=True))
            stack.enter_context(patch.object(module, "single_threaded", return_value=True))
            stack.enter_context(patch.object(module, "_pid_scope"))
            stack.enter_context(
                patch.object(
                    module, "_program", return_value=observation()["service"]["executable"]
                )
            )
            stack.enter_context(patch.object(module, "_account", return_value=(991, 991)))
            stack.enter_context(
                patch.object(module, "_socket", return_value=observation()["bus"]["socket"])
            )
            stack.enter_context(
                patch.object(module, "_layout", return_value=(sample["stub"], layout))
            )
            stack.enter_context(
                patch.object(
                    module,
                    "_namespaces",
                    side_effect=lambda pid="self": copy.deepcopy(
                        caller if pid == "self" else service
                    ),
                )
            )
            stack.enter_context(patch.object(module, "_bus", return_value="b" * 32))
            owner_mock = stack.enter_context(patch.object(module, "_owner", return_value=owner))
            identity_mock = stack.enter_context(
                patch.object(module, "_identity", return_value=identity)
            )
            sweep_mock = stack.enter_context(
                patch.object(
                    module, "_sweep", side_effect=[copy.deepcopy(sweep), copy.deepcopy(sweep)]
                )
            )
            stack.enter_context(patch.object(module, "_Handles", return_value=handles))
            stack.enter_context(
                patch.object(
                    module, "select", SimpleNamespace(poll=lambda poller=poller: poller, POLLIN=1)
                )
            )
            stack.enter_context(
                patch.object(
                    module.os, "fstat", side_effect=[metadata(st_ino=201), metadata(st_ino=102)]
                )
            )
            yield SimpleNamespace(
                sample=sample,
                handles=handles,
                poller=poller,
                owner=owner_mock,
                identity=identity_mock,
                sweep=sweep_mock,
            )

    def rejected(self, operation, *args):
        with self.assertRaises(ClientError) as caught:
            operation(*args)
        self.assertEqual(caught.exception.code, "resolved_state_unavailable")

    def test_valid_consistent_observation_allows_private_service_mount_but_same_network(self):
        with self.model() as model:
            actual = module.observe()
        self.assertEqual(json.loads(actual["configured"]), model.sample)
        self.assertNotEqual(actual["caller"]["mnt"], actual["service"]["namespaces"]["mnt"])
        self.assertEqual(actual["caller"]["net"], actual["service"]["namespaces"]["net"])
        self.assertEqual(actual["bus"]["unique"], ":1.7")
        self.assertEqual(model.sweep.call_count, 2)
        self.assertFalse(model.handles.__exit__.call_args.args[0])

    def test_changed_generation_config_or_process_refuses_and_exits_handle_context(self):
        for changed in ("generation", "config", "process"):
            with self.subTest(changed=changed), self.model() as model:
                if changed == "generation":
                    model.owner.side_effect = [(":1.7", 7, 991), (":1.8", 8, 991)]
                elif changed == "process":
                    first = model.identity.return_value
                    model.identity.side_effect = [first, dict(first, start="124")]
                else:
                    model.sweep.side_effect = [
                        (model.sample, {}, {}),
                        (dict(model.sample, v=2), {}, {}),
                    ]
                self.rejected(module.observe)
                model.handles.__exit__.assert_called_once()

    def test_dead_or_unknown_pidfd_state_never_yields_a_view(self):
        for result in ([1], None, False):
            with self.subTest(result=result), self.model() as model:
                model.poller.poll.return_value = result
                self.rejected(module.observe)
                model.identity.assert_not_called()
                model.handles.__exit__.assert_called_once()

    def test_uncertain_bounded_worker_error_keeps_original_cleanup_owner(self):
        error = ClientError("key_operation_failed", "fixed")
        error.cleanup_owner = object()
        with self.model() as model:
            model.sweep.side_effect = error
            with self.assertRaises(ClientError) as caught:
                module.observe()
        self.assertIs(caught.exception, error)
        self.assertIs(caught.exception.cleanup_owner, error.cleanup_owner)

    def test_unsupported_platform_refuses_before_path_or_process_access(self):
        with (
            patch.object(module.sys, "platform", "win32"),
            patch.object(module, "_program") as program,
        ):
            self.rejected(module.observe)
        program.assert_not_called()

    def test_full_inventory_requires_every_os_link_canonical_path_without_duplicates(self):
        interfaces = [(1, "lo"), (2, "qa-dns0")]
        self.assertEqual(
            module._inventory(tree(), interfaces),
            {module.OBJECT + "/link/_31": "lo", module.OBJECT + "/link/_32": "qa-dns0"},
        )
        for data, names in (
            (tree().replace(b"/link/_32\n", b"/link/_2\n"), interfaces),
            (tree(), [(1, "lo")]),
            (tree() + (module.OBJECT + "/link/_32\n").encode(), interfaces),
            (tree(), [(1, "same"), (2, "same")]),
            (tree(), [(True, "lo"), (2, "qa-dns0")]),
            (tree(), [(1, "bad/name"), (2, "qa-dns0")]),
            (b"x" * 16385, interfaces),
        ):
            self.rejected(module._inventory, data, names)

    def test_complete_sweep_targets_unique_owner_and_detects_inventory_change(self):
        stub = view()["stub"]
        responses = [
            tree(),
            raw(wire_fields("manager")),
            raw(wire_fields("link")),
            raw(wire_fields("link")),
            tree(),
        ]
        with (
            patch.object(module, "_call", side_effect=responses) as call,
            patch.object(module.socket, "if_nameindex", return_value=[(1, "lo"), (2, "qa-dns0")]),
            patch.object(module, "_layout", return_value=(stub, {})),
        ):
            result, links, _layout = module._sweep(":1.7", module.time.monotonic() + 10, 991, 991)
        self.assertEqual(set(result["links"]), set(links))
        self.assertTrue(all(item.args[0][2] == ":1.7" for item in call.call_args_list))
        with (
            patch.object(module, "_call", side_effect=responses),
            patch.object(
                module.socket,
                "if_nameindex",
                side_effect=[[(1, "lo"), (2, "qa-dns0")], [(1, "lo")]],
            ),
        ):
            self.rejected(module._sweep, ":1.7", module.time.monotonic() + 10, 991, 991)

    def test_local_service_account_uses_bounded_file_and_rejects_ambiguous_or_root_uid(self):
        good = b"root:x:0:0:root:/:/bin/false\nsystemd-resolve:x:991:991:svc:/:/bin/false\n"
        with (
            patch.object(module, "_parents"),
            patch.object(module, "_read", return_value=(good, None)),
        ):
            self.assertEqual(module._account(), (991, 991))
        for content in (
            good + good,
            good.replace(b":991:991:", b":0:991:"),
            good.replace(b":991:991:", b":991:-1:"),
            b"root:x:0:0:root:/:/bin/false\n",
        ):
            with (
                patch.object(module, "_parents"),
                patch.object(module, "_read", return_value=(content, None)),
            ):
                self.rejected(module._account)

    def test_expired_or_nonfinite_budget_never_starts_worker(self):
        for remaining in (0, -1, float("nan"), float("inf")):
            with (
                patch.object(module.time, "monotonic", return_value=0),
                patch.object(module, "run_bounded") as worker,
            ):
                self.rejected(module._call, ["fixed"], remaining)
            worker.assert_not_called()


class HandleTests(unittest.TestCase):
    def test_all_read_handles_close_once_in_reverse_order_even_if_one_close_fails(self):
        handles = module._Handles()
        handles.descriptors = [20, 21, 22]
        error = OSError("model close error")
        with patch.object(module.os, "close", side_effect=[None, error, None]) as close:
            with self.assertRaises(OSError) as caught:
                handles.__exit__(None, None, None)
        self.assertIs(caught.exception, error)
        self.assertEqual([call.args for call in close.call_args_list], [(22,), (21,), (20,)])
        self.assertEqual(handles.descriptors, [])

    def test_cleanup_error_never_replaces_original_failure_or_retries_descriptor(self):
        handles = module._Handles()
        handles.descriptors = [20]
        original = ClientError("fixed", "original")
        with patch.object(module.os, "close", side_effect=OSError("close")) as close:
            handles.__exit__(ClientError, original, None)
            handles.__exit__(None, None, None)
        close.assert_called_once_with(20)
        self.assertEqual(len(original.__notes__), 1)

    def test_failed_adoption_closes_newly_opened_descriptor_and_keeps_first_error(self):
        handles = module._Handles()
        original = MemoryError("model adoption failure")
        handles.descriptors = SimpleNamespace(append=MagicMock(side_effect=original))
        with patch.object(module.os, "close") as close, self.assertRaises(MemoryError) as caught:
            handles.open(lambda: 20)
        self.assertIs(caught.exception, original)
        close.assert_called_once_with(20)

    def test_file_owner_mode_link_change_or_truncation_refuses_and_retires_fd(self):
        for changes, data in (
            ({}, b"ok\n"),
            ({"st_uid": 1}, b"ok\n"),
            ({"st_nlink": 2}, b"ok\n"),
            ({"st_mode": stat.S_IFREG | 0o666}, b"ok\n"),
            ({}, b"x"),
        ):
            info = metadata(**changes)
            path = MagicMock()
            path.lstat.return_value = info
            model = SimpleNamespace(
                O_RDONLY=0,
                O_NOFOLLOW=1,
                O_CLOEXEC=2,
                O_NONBLOCK=4,
                open=MagicMock(return_value=20),
                fstat=MagicMock(return_value=info),
                read=MagicMock(return_value=data),
                close=MagicMock(),
            )
            with patch.object(module, "os", model):
                if changes or data != b"ok\n":
                    with self.assertRaises(ClientError):
                        module._read(path, 0, 100)
                else:
                    self.assertEqual(module._read(path, 0, 100)[0], data)
            model.close.assert_called_once_with(20)


class EnvelopeAndPidScopeTests(unittest.TestCase):
    def test_saved_view_lossless_detached_and_strict(self):
        value = observation()
        actual = module.validate(value)
        self.assertEqual(actual, value)
        self.assertIsNot(actual, value)
        self.assertIn(str(2**64 - 1), actual["configured"])
        for field, bad in (
            ("v", True),
            ("caller", {}),
            ("bus", {}),
            ("service", {}),
            ("interfaces", {}),
            ("configured", "{}"),
        ):
            with self.subTest(field=field), self.assertRaises(ClientError):
                module.validate(dict(value, **{field: bad}))

    def test_saved_generation_types_namespace_and_metadata_never_default(self):
        value = observation()
        variants = []
        for key, bad in (
            ("id", "x" * 32),
            ("unique", "org.freedesktop.resolve1"),
            ("socket", [1]),
            ("socket", [5, 100, 1, 0, stat.S_IFSOCK, 1, 0, 0, 0]),
        ):
            other = copy.deepcopy(value)
            other["bus"][key] = bad
            variants.append(other)
        other = copy.deepcopy(value)
        other["service"]["namespaces"]["net"] = [5, 999]
        variants.append(other)
        other = copy.deepcopy(value)
        other["service"]["executable"]["metadata"][4] |= 0o022
        variants.append(other)
        other = copy.deepcopy(value)
        other["configured"] = " " + other["configured"]
        variants.append(other)
        other = copy.deepcopy(value)
        other["interfaces"][module.OBJECT + "/link/_32"] = "bad/name"
        variants.append(other)
        for candidate in variants:
            with self.subTest(candidate=candidate), self.assertRaises(ClientError):
                module.validate(candidate)

    def test_pid_scope_mismatch_refuses_before_bus_pid_and_service_pidfd(self):
        with (
            patch.object(module.os, "readlink", return_value=str(os.getpid() + 1)),
            patch.object(module, "_bus") as bus,
            patch.object(module.os, "pidfd_open", create=True) as pidfd,
            self.assertRaises(ClientError),
        ):
            module._pid_scope(100)
        bus.assert_not_called()
        pidfd.assert_not_called()

    def test_root_listener_creator_and_driver_require_actual_connection_proof(self):
        for peer_pid, uid, driver in (
            (77, 0, 77),
            (1, 0, 835),
            (77, 0, 78),
            (77, 1, 77),
            (0, 0, 0),
        ):
            with (
                patch.object(module.os, "readlink", return_value=str(os.getpid())),
                patch.object(module.socket, "AF_UNIX", 1, create=True),
                patch.object(module.socket, "SO_PEERCRED", 17, create=True),
                patch.object(module.socket, "socket") as factory,
                patch.object(module, "_remaining", return_value=1),
                patch.object(module, "_prove_bus_peer") as prove,
                patch.object(module, "_bus", return_value=driver) as bus,
            ):
                connection = factory.return_value.__enter__.return_value
                connection.getsockopt.return_value = struct.pack("iII", peer_pid, uid, 0)
                if peer_pid > 0 and uid == 0:
                    module._pid_scope(100)
                    bus.assert_called_once_with(
                        "GetConnectionUnixProcessID", "s", ["org.freedesktop.DBus"], "u", 100
                    )
                    prove.assert_called_once_with(connection, driver, 100)
                else:
                    with self.assertRaises(ClientError):
                        module._pid_scope(100)
                    prove.assert_not_called()
                factory.return_value.__exit__.assert_called_once()

    def test_kernel_peer_decoder_rejects_ambiguous_wrong_or_truncated_records(self):
        def wire(attributes=None, **changes):
            fields = dict(
                kind=20, flags=0, seq=1, port=1234, family=1, socktype=1, state=1, pad=0, inode=17
            )
            fields.update(changes)
            attrs = (
                struct.pack("=HHI", 8, 2, 18) + struct.pack("=HHBxxx", 5, 6, 0)
                if attributes is None
                else attributes
            )
            return (
                struct.pack(
                    "=IHHII",
                    32 + len(attrs),
                    fields["kind"],
                    fields["flags"],
                    fields["seq"],
                    fields["port"],
                )
                + struct.pack(
                    "=BBBBIII",
                    *(fields[n] for n in ("family", "socktype", "state", "pad", "inode")),
                    1,
                    0,
                )
                + attrs
            )

        self.assertEqual(module._diag_peer(wire(), 17, 1, 1234), 18)
        variants = [b"", wire()[:-1], wire() + b"\0", b"x" * 1025]
        variants += [
            wire(**{k: v})
            for k, v in (
                ("kind", 2),
                ("flags", 2),
                ("seq", 2),
                ("port", 0),
                ("family", 2),
                ("socktype", 2),
                ("state", 10),
                ("pad", 1),
                ("inode", 18),
            )
        ]
        variants += [
            wire(attributes=a)
            for a in (
                b"",
                struct.pack("=HHI", 8, 2, 0),
                struct.pack("=HHI", 8, 2, 17),
                struct.pack("=HHI", 8, 2, 18) * 2,
                struct.pack("=HHI", 8, 7, 18),
                struct.pack("=HHI", 9, 2, 18),
                struct.pack("=HHI", 8, 2, 18) + struct.pack("=HHBxxx", 5, 6, 1),
            )
        ]
        for packet in variants:
            with self.subTest(size=len(packet)), self.assertRaises(ClientError):
                module._diag_peer(packet, 17, 1, 1234)

    @unittest.skipUnless(sys.platform == "linux", "Linux own-socket kernel diagnostic")
    def test_actual_single_own_socket_query_returns_exact_peer_inode(self):
        left, right = socket.socketpair()
        try:
            peer = module._socket_peer(left, time.monotonic() + 1)
            self.assertEqual(peer, os.fstat(right.fileno()).st_ino)
        finally:
            left.close()
            right.close()

    def test_unknown_bus_account_is_refused_before_any_process_handle(self):
        for uid in (True, 102):
            with (
                patch.object(module, "_program", return_value={}),
                patch.object(module, "_bus", return_value=uid),
                patch.object(module, "_account", return_value=(101, 101)),
                patch.object(module, "_Handles") as handles,
                self.assertRaises(ClientError),
            ):
                module._prove_bus_peer(object(), 835, 100)
            handles.assert_not_called()

    def test_single_query_cannot_accept_foreign_sender_ancillary_or_truncation(self):
        packet = (
            struct.pack("=IHHII", 40, 20, 0, 1, 1234)
            + struct.pack("=BBBBIII", 1, 1, 1, 0, 17, 1, 0)
            + struct.pack("=HHI", 8, 2, 18)
        )
        for variant in ("valid", "sender", "ancillary", "flags", "short-send"):
            with (
                patch.object(module.os, "fstat", return_value=metadata(st_ino=17)),
                patch.object(module.socket, "AF_NETLINK", 16, create=True),
                patch.object(module.socket, "socket") as factory,
                patch.object(module, "_remaining", return_value=1),
            ):
                diagnostic = factory.return_value.__enter__.return_value
                diagnostic.getsockname.return_value = (1234, 0)
                diagnostic.sendto.return_value = 39 if variant == "short-send" else 40
                diagnostic.recvmsg.return_value = (
                    packet,
                    [(1, 2, b"x")] if variant == "ancillary" else [],
                    1 if variant == "flags" else 0,
                    (1, 0) if variant == "sender" else (0, 0),
                )
                if variant == "valid":
                    self.assertEqual(
                        module._socket_peer(SimpleNamespace(fileno=lambda: 10), 100), 18
                    )
                else:
                    with self.assertRaises(ClientError):
                        module._socket_peer(SimpleNamespace(fileno=lambda: 10), 100)
                request, address = diagnostic.sendto.call_args.args
                self.assertEqual(address, (0, 0))
                self.assertEqual(struct.unpack("=IHHII", request[:16]), (40, 20, 1, 1, 1234))
                self.assertEqual(
                    struct.unpack("=BBHIIIII", request[16:]),
                    (1, 0, 0, 0xFFFFFFFF, 17, 4, 0xFFFFFFFF, 0xFFFFFFFF),
                )
                factory.return_value.__exit__.assert_called_once()

    def test_driver_peer_proof_requires_owned_endpoint_same_pid_namespace_and_live_pidfd(self):
        for variant in ("valid", "namespace", "endpoint", "dead", "changed-peer"):
            handles = MagicMock()
            handles.__enter__.return_value = handles
            handles.open.side_effect = [10, 11]
            poller = MagicMock()
            poller.poll.return_value = [1] if variant == "dead" else []
            entries = MagicMock()
            entries.__enter__.return_value = [SimpleNamespace(name="7", path="/proc/835/fd/7")]
            with (
                patch.object(module, "_Handles", return_value=handles),
                patch.object(module, "_program", return_value={"trusted": True}),
                patch.object(module, "_bus", return_value=0),
                patch.object(module, "_identity", return_value={"identity": True}),
                patch.object(
                    module, "select", SimpleNamespace(poll=lambda poller=poller: poller, POLLIN=1)
                ),
                patch.object(module.Path, "stat", return_value=metadata(st_ino=111)),
                patch.object(
                    module.os,
                    "fstat",
                    return_value=metadata(st_ino=222 if variant == "namespace" else 111),
                ),
                patch.object(module.os, "scandir", return_value=entries),
                patch.object(
                    module.os,
                    "readlink",
                    return_value="socket:[999]" if variant != "endpoint" else "socket:[998]",
                ),
                patch.object(
                    module,
                    "_socket_peer",
                    side_effect=[999, 998 if variant == "changed-peer" else 999],
                ),
                patch.object(module, "_remaining", return_value=1),
                patch.object(module.time, "monotonic", side_effect=[0, 2]),
            ):
                if variant == "valid":
                    module._prove_bus_peer(object(), 835, 100)
                else:
                    with self.assertRaises(ClientError):
                        module._prove_bus_peer(object(), 835, 100)
            handles.__exit__.assert_called_once()


if __name__ == "__main__":
    unittest.main()
