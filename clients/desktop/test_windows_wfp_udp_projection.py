"""Real memory construction; no WFP invocation or installed runtime claim."""

import ctypes
import gc
import unittest
from unittest.mock import patch

from maskproxy_device import windows_wfp_udp_projection as module
from maskproxy_device.errors import ClientError
from maskproxy_device.windows_wfp_udp_intent import UdpBlockCandidate


def candidate():
    return UdpBlockCandidate(r"C:\private\openvpn.exe", "a" * 64, "10.20.11.99", 1194)


def projection(app=b"\0\x01\xff\0"):
    return module.UdpBlockProjection(candidate(), app, bytes(range(16)), bytes(range(16, 32)))


class ProjectionTests(unittest.TestCase):
    def refuse(self, operation):
        with self.assertRaises(ClientError) as caught:
            operation()
        self.assertEqual(caught.exception.code, "invalid_wfp_udp_projection")
        self.assertEqual(str(caught.exception), "The inactive UDP filtering projection is invalid.")

    def test_fixed_semantics_and_host_order(self):
        value = projection().snapshot()
        self.assertEqual(value["filter_key"], "03020100-0504-0706-0809-0a0b0c0d0e0f")
        self.assertEqual(value["sublayer_key"], "13121110-1514-1716-1819-1a1b1c1d1e1f")
        self.assertEqual(value["layer"], "c38d57d1-05a7-4c33-904f-7fbceee60e82")
        self.assertEqual(value["label"], "MaskProxy UDP block candidate")
        self.assertEqual(value["flags"], 0)
        self.assertTrue(value["provider_absent"])
        self.assertTrue(value["provider_data_empty"])
        self.assertEqual(value["weight_type"], 0)
        self.assertEqual(value["condition_count"], 4)
        self.assertEqual(value["action"], 0x1001)
        self.assertTrue(value["context_zero"])
        self.assertTrue(value["reserved_absent"])
        self.assertEqual(value["filter_id"], 0)
        self.assertEqual(value["effective_weight_type"], 0)
        self.assertEqual(
            value["conditions"],
            [
                dict(
                    field="d78e1e87-8644-4ea5-9437-d809ecefc971", match=0, type=12, value="0001ff00"
                ),
                dict(field="3971ef2b-623e-4f9a-8cb1-6e79b806b9a7", match=0, type=1, value=17),
                dict(
                    field="b235ae9a-1d64-49b8-a44c-5ff3d9095045", match=0, type=3, value=0x0A140B63
                ),
                dict(field="c35a604d-d22b-4e1a-91b4-68f674ee674b", match=0, type=2, value=1194),
            ],
        )

    def test_owned_pointers_and_utf16(self):
        owner = projection()
        row, conditions, blob, app, label = owner._buffers
        self.assertEqual(row.filterCondition, ctypes.addressof(conditions))
        self.assertEqual(conditions[0].conditionValue.pointer, ctypes.addressof(blob))
        self.assertEqual(blob.data, ctypes.addressof(app))
        self.assertEqual(blob.size, 4)
        self.assertEqual(row.displayData.name, ctypes.addressof(label))
        self.assertIsNone(row.displayData.description)
        self.assertEqual(bytes(label), ("MaskProxy UDP block candidate\0").encode("utf-16-le"))

    def test_unused_union_bytes_and_padding_are_zero(self):
        row, conditions, *_ = projection()._buffers
        self.assertEqual(row.weight.data.storage, 0)
        self.assertEqual(row.effectiveWeight.data.storage, 0)
        self.assertEqual(bytes(row.action.key), bytes(16))
        for condition, width in zip(conditions[1:], (1, 4, 2), strict=True):
            self.assertEqual(bytes(condition.conditionValue.data)[width:], bytes(8 - width))

    def test_layout_offsets_and_alignments(self):
        self.assertEqual(
            module._layout(),
            dict(
                sizes=dict(value=16, condition=40, action=20, filter=200),
                filter_offsets=dict(
                    filterKey=0,
                    displayData=16,
                    flags=32,
                    providerKey=40,
                    providerData=48,
                    layerKey=64,
                    subLayerKey=80,
                    weight=96,
                    numFilterConditions=112,
                    filterCondition=120,
                    action=128,
                    context=152,
                    reserved=168,
                    filterId=176,
                    effectiveWeight=184,
                ),
            ),
        )
        self.assertEqual(module._Condition.conditionValue.offset, 24)
        self.assertEqual(module._Value.data.offset, 8)
        self.assertEqual(ctypes.alignment(module._Filter), 8)

    def test_snapshot_detached_after_gc(self):
        owner = projection()
        value = owner.snapshot()
        value["conditions"][0]["value"] = "corrupted"
        gc.collect()
        self.assertEqual(owner.snapshot()["conditions"][0]["value"], "0001ff00")
        self.assertNotIn("C:\\private", repr(owner))
        self.assertFalse(
            any(
                hasattr(owner, name)
                for name in (
                    "add",
                    "close",
                    "delete",
                    "execute",
                    "pointer",
                    "engine",
                    "adopt",
                )
            )
        )

    def test_appid_bounds_and_embedded_nul(self):
        for size in (1, 65536):
            with self.subTest(size=size):
                self.assertEqual(
                    projection(b"\0" * size).snapshot()["conditions"][0]["value"], "00" * size
                )
        for app in (b"", b"x" * 65537, bytearray(b"x"), memoryview(b"x"), None, 1, "x"):
            with self.subTest(kind=type(app)):
                self.refuse(lambda app=app: projection(app))

    def test_guid_keys_strict_and_distinct(self):
        good = bytes(range(16))
        for key in (None, "1" * 16, bytearray(good), b"\0" * 16, b"x" * 15, b"x" * 17):
            self.refuse(lambda key=key: module.UdpBlockProjection(candidate(), b"x", key, good))
            self.refuse(lambda key=key: module.UdpBlockProjection(candidate(), b"x", good, key))
        self.refuse(lambda: module.UdpBlockProjection(candidate(), b"x", good, good))

    def test_exact_candidate_and_revalidation(self):
        self.refuse(lambda: module.UdpBlockProjection(None, b"x", b"a" * 16, b"b" * 16))
        value = candidate()
        object.__setattr__(value, "remote_port", True)
        self.refuse(lambda: module.UdpBlockProjection(value, b"x", b"a" * 16, b"b" * 16))
        value = candidate()
        object.__delattr__(value, "remote_address")
        self.refuse(lambda: module.UdpBlockProjection(value, b"x", b"a" * 16, b"b" * 16))

    def test_unsupported_layout_refuses(self):
        with patch.object(module.sys, "byteorder", "big"):
            self.refuse(projection)
        with patch.object(module, "_layout", return_value={"sizes": {}}):
            self.refuse(projection)

    def test_subclass_forged_and_deleted_state(self):
        class Other(module.UdpBlockProjection):
            pass

        self.refuse(lambda: Other(candidate(), b"x", b"a" * 16, b"b" * 16))
        self.refuse(module.UdpBlockProjection.__new__(module.UdpBlockProjection).snapshot)
        for name in ("_buffers", "_seals"):
            owner = projection()
            delattr(owner, name)
            self.refuse(owner.snapshot)
        self.refuse(lambda: module.UdpBlockProjection.snapshot(object()))

    def test_each_owned_buffer_tamper_refuses(self):
        for index in range(5):
            owner = projection()
            value = owner._buffers[index]
            raw = (ctypes.c_ubyte * ctypes.sizeof(value)).from_buffer(value)
            raw[-1] ^= 1
            self.refuse(owner.snapshot)

    def test_invalid_pointer_never_followed(self):
        for index, attr in ((0, "filterCondition"), (2, "data")):
            owner = projection()
            setattr(owner._buffers[index], attr, 1)
            self.refuse(owner.snapshot)
        owner = projection()
        owner._buffers[1][0].conditionValue.pointer = 1
        self.refuse(owner.snapshot)

    def test_bad_state_types_refuse(self):
        for bad in (None, (), [], (None,) * 5):
            owner = projection()
            owner._buffers = bad
            self.refuse(owner.snapshot)
        for bad in (None, (), [], (None,) * 5, (b"",) * 5):
            owner = projection()
            owner._seals = bad
            self.refuse(owner.snapshot)

    def test_normal_operations_have_no_resource_effects(self):
        import builtins
        import socket
        import subprocess
        from contextlib import ExitStack
        from pathlib import Path

        with ExitStack() as traps:
            for target, name in (
                (builtins, "open"),
                (Path, "open"),
                (Path, "stat"),
                (socket, "socket"),
                (socket, "getaddrinfo"),
                (subprocess, "Popen"),
                (ctypes, "CDLL"),
            ):
                traps.enter_context(
                    patch.object(target, name, side_effect=AssertionError("resource effect"))
                )
            if hasattr(ctypes, "WinDLL"):
                traps.enter_context(
                    patch.object(ctypes, "WinDLL", side_effect=AssertionError("native effect"))
                )
            self.assertEqual(projection().snapshot()["condition_count"], 4)


if __name__ == "__main__":
    unittest.main()
