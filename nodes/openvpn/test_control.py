"""Real socket framing tests; synthetic daemon replies are explicit fixtures."""

import socket
import time
import unittest

from control import Management

HEADER = "HEADER\tCLIENT_LIST\tCommon Name\tClient ID\tUsername\n"
TAIL = "HEADER\tROUTING_TABLE\tVirtual Address\nGLOBAL_STATS\tdco_enabled\t0\nEND\n"


def status(cids=()):
    return (
        "TITLE\tOpenVPN 2.6\nTIME\tnow\t123\n"
        + HEADER
        + "".join(f"CLIENT_LIST\tprofile\t{cid}\tmpd_name\n" for cid in cids)
        + TAIL
    )


class ManagementTests(unittest.TestCase):
    def setUp(self):
        local, self.peer = socket.socketpair()
        self.addCleanup(local.close)
        self.addCleanup(self.peer.close)
        self.management = Management(local)

    def start_status(self):
        self.assertTrue(self.management.request_status())
        self.assertEqual(self.peer.recv(100), b"status 3\n")

    def test_complete_snapshot_and_request_freshness(self):
        self.start_status()
        before = time.monotonic()
        self.peer.sendall(status(["1", "45"]).encode())
        self.assertEqual(self.management.events(), [])
        reply = self.management.take_status()
        self.assertEqual(reply["cids"], {"1", "45"})
        self.assertLessEqual(reply["requested_at"], before)
        self.assertIsNone(self.management.take_status())

    def test_empty_status_is_complete_only_after_end(self):
        self.start_status()
        payload = status().encode()
        for part in (payload[:13], payload[13:-4]):
            self.peer.sendall(part)
            self.management.events()
            self.assertIsNone(self.management.take_status())
        self.peer.sendall(payload[-4:])
        self.management.events()
        self.assertEqual(self.management.take_status()["cids"], set())

    def test_notifications_remain_separate_when_interleaved_inside_status(self):
        self.start_status()
        notify = (
            ">CLIENT:REAUTH,7,3\n>CLIENT:ENV,username=stable\n"
            ">CLIENT:ENV,password=ephemeral\n>CLIENT:ENV,END\n"
        )
        self.peer.sendall(status(["7"]).replace(HEADER, HEADER + notify).encode())
        self.assertEqual(
            self.management.events(),
            [
                (
                    ["REAUTH", "7", "3"],
                    {
                        "username": "stable",
                        "password": "ephemeral",
                    },
                )
            ],
        )
        self.assertEqual(self.management.take_status()["cids"], {"7"})

    def test_one_inflight_and_unconsumed_response_prevent_new_request(self):
        self.start_status()
        self.assertFalse(self.management.request_status())
        self.peer.sendall(status().encode())
        self.management.events()
        self.assertFalse(self.management.request_status())
        self.management.take_status()
        self.assertTrue(self.management.request_status())

    def test_kill_success_and_disconnect_are_not_a_complete_snapshot(self):
        self.start_status()
        self.peer.sendall(
            b"SUCCESS: client-kill command succeeded\nERROR: client-kill command failed\n"
            b">CLIENT:DISCONNECT,9\n>CLIENT:ENV,END\n"
        )
        self.assertEqual(self.management.events(), [(["DISCONNECT", "9"], {})])
        self.assertIsNone(self.management.take_status())

    def test_timeout_poisons_stream_and_late_snapshot_cannot_be_reused(self):
        self.start_status()
        self.management.status_request["started"] -= 3
        with self.assertRaises(RuntimeError):
            self.management.events()
        self.peer.sendall(status().encode())
        for action in (
            self.management.events,
            self.management.request_status,
            self.management.take_status,
        ):
            with self.assertRaises(RuntimeError):
                action()

    def test_bad_status_truncated_eof_and_bad_cids_fail_closed(self):
        for bad in (
            "END\n",
            status(["01"]),
            status(["1", "1"]),
            status([str(2**32)]),
            status().replace("Client ID", "Unknown ID"),
            status().replace("GLOBAL_STATS\tdco_enabled\t0\n", ""),
        ):
            with self.subTest(bad=bad):
                a, b = socket.socketpair()
                try:
                    m = Management(a)
                    m.request_status()
                    b.recv(100)
                    b.sendall(bad.encode())
                    with self.assertRaises(RuntimeError):
                        m.events()
                    self.assertTrue(m.broken)
                    with self.assertRaises(RuntimeError):
                        m.take_status()
                finally:
                    a.close()
                    b.close()
        self.start_status()
        self.peer.close()
        with self.assertRaises(RuntimeError):
            self.management.events()


if __name__ == "__main__":
    unittest.main(verbosity=2)
