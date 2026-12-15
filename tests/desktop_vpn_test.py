"""Explicit actual Linux TPM/controller/VPN acceptance, not a multi-host claim.

The initial software profile setup and loopback control bridge are fixtures.
All protected signatures, production controller Auth/reauth, tunnel packets,
owner disconnect fences and financial ledger checks in the new target are real.
"""

import argparse
import json
import os
import re
import resource
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

RUNTIME = None
if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--runtime", required=True)
    options, remaining = parser.parse_known_args()
    RUNTIME = options.runtime
    sys.argv = [sys.argv[0], *remaining]

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "clients/desktop"))
import openvpn_test as native  # noqa: E402
import test_profiles as profile_fixture  # noqa: E402
from control.models import DeviceBinding  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.keys import ProviderClient, fingerprint  # noqa: E402
from maskproxy_device.state import identity_for  # noqa: E402
from maskproxy_device.vpn_runtime import ApprovedRuntime  # noqa: E402


class DesktopVpnTests(native.OpenVpnTests):
    @classmethod
    def setUpClass(cls):
        if sys.platform != "linux" or os.geteuid() != 0 or not RUNTIME:
            raise RuntimeError("Explicit native Linux root/TPM and approved --runtime are required")
        with ApprovedRuntime(RUNTIME):
            pass
        super().setUpClass()

    def cli(self, *arguments):
        return [
            sys.executable,
            str(ROOT / "clients/desktop/maskproxy_device"),
            "--state-dir",
            str(self.state_directory),
            *arguments,
        ]

    def command_result(self, *arguments):
        return json.loads(self.run_in(self.client, self.cli(*arguments)))

    def wait_log(self, process, marker, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = process.log_path.read_text()
            if marker in value:
                return
            if process.poll() is not None:
                break
            time.sleep(0.05)
        # Production CLI only logs fixed public events/errors, not core/config output.
        self.fail(
            "Expected protected controller event missing: " + process.log_path.read_text()[-2000:]
        )

    def sequence(self, duration=0.5, drain=0.5):
        value = self.run_in(
            self.client,
            [
                sys.executable,
                str(ROOT / "tests/traffic_probe.py"),
                "198.18.0.2",
                "17000",
                "--duration",
                str(duration),
                "--interval",
                "0.05",
                "--drain",
                str(drain),
            ],
        )
        result = json.loads(value)
        self.assertEqual(result["received"], result["sent"])
        self.assertGreater(result["received"], 0)
        self.assertEqual((result["duplicates"], result["invalid"]), (0, 0))
        return result

    def independent_ledger(self, delivered):
        per_direction = delivered * (128 + 28)
        minimum = per_direction * 2  # Successful IPv4 UDP echo lower bound only.
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            account = native.AccountEntitlement.objects.get(user=self.user)
            if account.upload_bytes >= per_direction and account.download_bytes >= per_direction:
                break
            time.sleep(0.1)
        with native.transaction.atomic():
            account = native.AccountEntitlement.objects.get(user=self.user)
            events = native.UsageEvent.objects.filter(user=self.user, epoch=account.epoch)
            totals = events.aggregate(
                upload=native.Sum("upload_bytes"),
                download=native.Sum("download_bytes"),
                uncertain=native.Sum("unconfirmed_bytes"),
            )
            self.assertEqual(
                (account.upload_bytes, account.download_bytes, account.unconfirmed_bytes),
                tuple(totals[key] or 0 for key in ("upload", "download", "uncertain")),
            )
            reserved = (
                native.OpenVpnLease.objects.filter(
                    user=self.user, epoch=account.epoch, state="active"
                ).aggregate(total=native.Sum("amount"))["total"]
                or 0
            )
            self.assertEqual(account.reserved_bytes, reserved)
            charged = account.upload_bytes + account.download_bytes + account.unconfirmed_bytes
            # This fresh namespace generates only the counted successful IPv4
            # UDP echo samples; no app/control traffic shares the TUN path.
            self.assertEqual(account.upload_bytes, per_direction)
            self.assertEqual(account.download_bytes, per_direction)
            self.assertEqual(
                account.unconfirmed_bytes,
                0,
                "Healthy measured flow cannot pass by forfeiting unknown counters",
            )
            self.assertGreaterEqual(charged, minimum)
            self.assertLessEqual(charged + reserved, account.quota_bytes)
            self.assertGreaterEqual(reserved, 0)
            for lease in native.OpenVpnLease.objects.filter(user=self.user, epoch=account.epoch):
                self.assertLessEqual(
                    lease.upload_bytes + lease.download_bytes + lease.unconfirmed_bytes,
                    lease.amount,
                )
            return dict(
                upload=account.upload_bytes,
                download=account.download_bytes,
                uncertain=account.unconfirmed_bytes,
                reserved=reserved,
                quota=account.quota_bytes,
                successful_echo_lower_bound=minimum,
            )

    def observed_connect(self, identity):
        # Observation only: no substituted loop, signer, HTTP result or fence.
        # Never inspect locals, arguments, returned tickets or frame values.
        observer = """import atexit,json,runpy,sys,threading,time
events=[]
def observe(frame,event,arg):
    name=frame.f_code.co_name
    module=frame.f_code.co_filename.replace('\\\\','/')
    if event in ('call','return') and len(events)<64 and (
        (module.endswith('/authorization.py') and name=='ticket') or
        (module.endswith('/vpn_management.py') and name=='credentials')):
        events.append(dict(operation=name,event=event,monotonic_ns=time.monotonic_ns()))
atexit.register(lambda: print(json.dumps(dict(auth_timing=events)),flush=True))
entry=sys.argv.pop(1)
sys.argv[0]=entry
sys.setprofile(observe)
threading.setprofile(observe)
runpy.run_path(entry,run_name='__main__')
"""
        command = self.cli("connect", identity, "--runtime", str(RUNTIME))
        return [command[0], "-c", observer, *command[1:]]

    def test_protected_controller_auth_forward_reauth_unbind_and_ledger(self):
        before = native.entitlement_json(self.user)
        # Retire the base harness software-only setup through actual owner/Agent fences.
        self.owner_unbind(self.identities[self.serial]["binding_id"])
        self.wait_switch()
        self.stop_process(type(self).agent)
        config = json.loads(self.config.read_text())
        config["reneg_seconds"] = 70
        self.config.write_text(json.dumps(config))
        type(self).agent = self.start_agent()
        self.wait_node()
        for namespace, mode in ((self.server, "server"), (self.client, "client")):
            relay = self.spawn(
                namespace,
                [sys.executable, str(ROOT / "tests/desktop_control_relay.py"), mode],
                "private-control-relay",
            )
            self.wait_log(relay, "ready", timeout=5)
        original = self.client_config.read_text()
        ca = x509.load_pem_x509_certificate(
            re.search(r"<ca>\s*(.*?)\s*</ca>", original, re.S).group(1).encode()
        )
        certificate = x509.load_pem_x509_certificate(
            re.search(r"<cert>\s*(.*?)\s*</cert>", original, re.S).group(1).encode()
        )
        configuration = profile_fixture.browser_export(
            ca, certificate, self.profile_private_key(), host="192.0.2.1", port=1194
        )
        profile = native.WORK / "protected-shared.ovpn"
        profile.write_bytes(configuration)
        profile.chmod(0o600)
        self.state_directory = native.WORK / "protected-state"
        origin = "http://127.0.0.1:18083"
        _, identity = identity_for(origin, self.device.pk)
        alias = "maskproxy-device-v1-" + identity
        client = None
        resource_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        try:
            imported = self.command_result("init", "--profile", str(profile), "--origin", origin)
            self.assertEqual(imported["identity"], identity)
            key = ProviderClient(self.state_directory / "keys").open(alias)
            self.assertEqual(key.fingerprint, imported["fingerprint"])
            self.assertTrue(key.export_rejected())
            public = serialization.load_pem_public_key(key.public_key_pem.encode())
            self.assertEqual(fingerprint(key.public_key_pem), imported["fingerprint"])
            self.owner_approve(SimpleNamespace(public_key=lambda: public))
            registered = self.command_result("enroll", identity)
            binding_id = registered["binding_id"]
            self.assertIsNotNone(binding_id)
            client = self.spawn(
                self.client,
                self.observed_connect(identity),
                "protected-controller",
            )
            self.clients.append(client)
            self.wait_log(client, '"event": "connected"')
            time.sleep(1.2)
            first = self.sequence()
            delivered = first["received"]
            print(
                json.dumps(
                    dict(
                        protected_initial_auth_and_echo=True,
                        successful_unique_echoes=delivered,
                        test_server_reneg_seconds=70,
                        observation_seconds=90,
                    )
                ),
                flush=True,
            )
            trace = native.WORK / "protected-reauth-sequence.json"
            sequence = self.spawn(
                self.client,
                [
                    sys.executable,
                    str(ROOT / "tests/traffic_probe.py"),
                    "198.18.0.2",
                    "17000",
                    "--duration",
                    "75",
                    "--interval",
                    "1",
                    "--drain",
                    "1",
                    "--trace-file",
                    str(trace),
                ],
                "protected-reauth-sequence",
            )
            self.clients.append(sequence)
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                keys = set(
                    native.DeviceAuthTicket.objects.filter(
                        certificate_id=self.serial, used_key_id__isnull=False
                    ).values_list("used_key_id", flat=True)
                )
                if len(keys) >= 2:
                    break
                if client.poll() is not None:
                    self.fail("Protected controller exited before actual TLS renegotiation")
                # A single live UDP socket spans reauth; retain every response's
                # RTT instead of discarding sockets after a100ms micro-probe.
                time.sleep(0.2)
            daemon = json.loads(self.config.with_suffix(self.config.suffix + ".state").read_text())[
                "daemon"
            ]
            arguments = daemon["argv"]
            server_log = type(self).agent.log_path.read_text()
            print(
                json.dumps(
                    dict(
                        reauth_diagnostic=True,
                        actual_server_reneg_seconds=arguments[arguments.index("--reneg-sec") + 1],
                        ticket_rows=native.DeviceAuthTicket.objects.filter(
                            certificate_id=self.serial
                        ).count(),
                        used_kids=sorted(keys),
                        unique_echoes_before_assert=delivered,
                        server_soft_resets=server_log.count("TLS: soft reset"),
                        server_tls_errors=server_log.count("TLS Error"),
                        client_connected_events=client.log_path.read_text().count(
                            '"event": "connected"'
                        ),
                        client_reconnecting_events=client.log_path.read_text().count(
                            '"event": "reconnecting"'
                        ),
                    )
                ),
                flush=True,
            )
            self.assertGreaterEqual(len(keys), 2)
            sequence.wait(timeout=20)
            measurement = json.loads(sequence.log_path.read_text())
            print(json.dumps(dict(reauth_sequence=measurement)), flush=True)
            # Keep the bounded sequence metadata outside the temporary fixture.
            print(json.dumps(dict(reauth_trace=json.loads(trace.read_text()))), flush=True)
            self.assertEqual(measurement["received"], measurement["sent"], measurement)
            self.assertGreater(measurement["received"], 0)
            self.assertEqual((measurement["duplicates"], measurement["invalid"]), (0, 0))
            delivered += measurement["received"]
            client_ids = set(
                native.DeviceAuthTicket.objects.filter(
                    certificate_id=self.serial, used_key_id__isnull=False
                ).values_list("used_client_id", flat=True)
            )
            self.assertEqual(len(client_ids), 1, "A reconnect is not the same TLS renegotiation")
            self.assertEqual(
                set(
                    native.DeviceAuthTicket.objects.filter(
                        certificate_id=self.serial, used_key_id__isnull=False
                    ).values_list("binding_id", flat=True)
                ),
                {binding_id},
            )
            second = self.sequence()
            self.owner_unbind(binding_id)
            self.wait_switch()
            client.wait(timeout=35)
            self.assertNotEqual(client.returncode, 0)
            for line in client.log_path.read_text().splitlines():
                if line.startswith('{"auth_timing":'):
                    print(line, flush=True)
            self.assertEqual(self.probe(namespace=self.client), 0)
            self.assertFalse(
                native.OpenVpnSession.objects.filter(
                    certificate_id=self.serial, disconnected_at__isnull=True
                ).exists()
            )
            status = self.command_result("status", identity)
            self.assertFalse(status["recovery_required"])
            denied = self.spawn(
                self.client,
                self.cli("connect", identity, "--runtime", str(RUNTIME)),
                "stale-controller",
            )
            self.clients.append(denied)
            denied.wait(timeout=35)
            self.assertNotEqual(denied.returncode, 0)
            error = denied.log_path.read_text()
            self.assertTrue(
                any(code in error for code in ("device_unbound", "stale_device_generation")), error
            )
            self.assertFalse(
                DeviceBinding.objects.filter(device=self.device, revoked_at__isnull=True).exists()
            )
            self.assertFalse(self.command_result("status", identity)["recovery_required"])
            after = native.entitlement_json(self.user)
            self.assertEqual(
                (after["quota_bytes"], after["valid_until"]),
                (before["quota_bytes"], before["valid_until"]),
            )
            self.assertIsNone(native.OpenVpnCertificate.objects.get(pk=self.serial).revoked_at)
            ledger = self.independent_ledger(delivered + second["received"])
            resource_after = resource.getrusage(resource.RUSAGE_CHILDREN)
            print(
                json.dumps(
                    dict(
                        protected_native=True,
                        successful_unique_echoes=delivered + second["received"],
                        used_ticket_kids=len(keys),
                        ledger=ledger,
                        child_cpu_seconds=(
                            resource_after.ru_utime
                            + resource_after.ru_stime
                            - resource_before.ru_utime
                            - resource_before.ru_stime
                        ),
                        child_peak_rss_kib=resource_after.ru_maxrss,
                    )
                ),
                flush=True,
            )
            # Late packets still fail; finish revocation/accounting diagnostics
            # first so a latency failure cannot hide those independent results.
            self.assertEqual(sequence.returncode, 0, measurement)
        finally:
            original = sys.exception()
            cleanup_errors = []
            for process in self.clients:
                try:
                    self.stop_process(process)
                except BaseException as error:
                    cleanup_errors.append(error)
            # Exact originally reserved alias only, no TPM reset/foreign-key cleanup.
            try:
                try:
                    key = ProviderClient(self.state_directory / "keys").open(alias)
                except ClientError as error:
                    if error.code != "device_key_missing":
                        raise
                else:
                    key.delete()
            except BaseException as error:
                cleanup_errors.append(error)
            try:
                # Never start a replacement if the owned old Agent cannot stop.
                self.stop_process(type(self).agent)
                config.pop("reneg_seconds", None)
                self.config.write_text(json.dumps(config))
                type(self).agent = self.start_agent()
                self.wait_node()
            except BaseException as error:
                cleanup_errors.append(error)
            if cleanup_errors:
                if original is None:
                    raise cleanup_errors[0]
                original.add_note("Exact owned native test cleanup could not be fully confirmed.")


if __name__ == "__main__":
    unittest.main(
        defaultTest="DesktopVpnTests.test_protected_controller_auth_forward_reauth_unbind_and_ledger"
    )
