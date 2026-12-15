"""Actual admission/sync services; physical closure reports are explicit node fixtures."""

import secrets
from datetime import timedelta
from pathlib import Path

import yaml
from django.test import TestCase
from django.utils import timezone
from openapi_schema_validator import OAS30Validator

from control import device_registration as registration
from control.models import DeviceBinding, DeviceSwitch, OpenVpnSession
from control.openvpn_service import admit_vpn, close_vpn, issue_certificate, sync_openvpn
from control.security import ApiError
from control.tests import test_device_registration as foundation
from control.tests.test_openvpn import request_for


class DeviceEnforcementTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        foundation.DeviceRegistrationTests.setUpTestData.__func__(cls)

    setUp = foundation.DeviceRegistrationTests.setUp
    challenge = foundation.DeviceRegistrationTests.challenge
    enroll = foundation.DeviceRegistrationTests.enroll
    approve = foundation.DeviceRegistrationTests.approve
    ticket = foundation.DeviceRegistrationTests.ticket
    account_unchanged = foundation.DeviceRegistrationTests.account_unchanged

    def sync(self, **changes):
        data = dict(
            request_id=secrets.token_hex(16),
            instance_id=self.node.instance_id,
            fingerprint=self.node.fingerprint,
            endpoint=self.node.endpoint,
            protocol="udp",
            server_address=self.node.server_address,
            dns=self.node.dns,
            sessions=[],
            settlements=[],
            mode="policy",
        )
        data.update(changes)
        result = sync_openvpn(data)
        spec = yaml.safe_load(
            (Path(__file__).resolve().parents[3] / "api/openapi.yaml").read_text()
        )

        def resolve(value):
            if isinstance(value, dict):
                if "$ref" in value:
                    return resolve(spec["components"]["schemas"][value["$ref"].rsplit("/", 1)[1]])
                return {key: resolve(item) for key, item in value.items()}
            return [resolve(item) for item in value] if isinstance(value, list) else value

        OAS30Validator(resolve(spec["components"]["schemas"]["OpenVpnSyncResponse"])).validate(
            result
        )
        return data, result

    def admit(self, bound, **changes):
        ticket = self.ticket(bound)
        data = dict(
            instance_id=self.node.instance_id,
            session_id=secrets.token_hex(16),
            client_id=17,
            key_id=0,
            serial=self.cert.pk,
            device_id=self.device.pk,
            source_ip="192.0.2.1",
            username=ticket["username"],
            password=ticket["password"],
        )
        data.update(changes)
        result = admit_vpn(data)
        self.assertEqual(result["device_auth_version"], 1)
        return data, result

    def test_bare_shared_profile_is_not_admission_authority(self):
        with self.assertRaises(ApiError) as raised:
            admit_vpn(
                dict(
                    instance_id=self.node.instance_id,
                    session_id=secrets.token_hex(16),
                    client_id=17,
                    serial=self.cert.pk,
                    device_id=self.device.pk,
                    source_ip="192.0.2.1",
                    key_id=0,
                )
            )
        self.assertEqual(raised.exception.code, "device_auth_required")
        self.assertFalse(OpenVpnSession.objects.exists())
        self.account_unchanged()

    def test_ticket_same_tuple_retry_and_new_key_renegotiation_use_live_binding(self):
        binding = self.enroll()["binding"]
        data, admitted = self.admit(binding)
        self.assertEqual(admit_vpn(data), admitted)
        for change in (
            dict(client_id=18),
            dict(key_id=1),
            dict(session_id=secrets.token_hex(16)),
        ):
            with self.subTest(change=change), self.assertRaises(ApiError):
                admit_vpn(data | change)
        fresh = self.ticket(binding)
        self.assertEqual(fresh["username"], data["username"])
        self.assertEqual(admit_vpn(data | dict(password=fresh["password"], key_id=1)), admitted)
        session = OpenVpnSession.objects.get()
        self.assertEqual(
            (session.binding_id, session.auth_generation), (binding["id"], binding["generation"])
        )

    def test_auth_expiry_does_not_allow_reusing_address_before_old_cid_closure(self):
        binding = self.enroll()["binding"]
        data, _ = self.admit(binding)
        OpenVpnSession.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        with self.assertRaises(ApiError) as raised:
            self.admit(binding, client_id=18)
        self.assertEqual(raised.exception.code, "vpn_device_online")
        close_vpn(dict(instance_id=self.node.instance_id, session_id=data["session_id"]))
        self.assertIsNone(OpenVpnSession.objects.get().disconnected_at)
        self.sync(closed_sessions=[dict(id=data["session_id"], client_id=17)])
        self.admit(binding, client_id=18)

    def test_settlement_mode_does_not_kill_sessions_or_create_switch_fences(self):
        binding = self.enroll()["binding"]
        data, _ = self.admit(binding)
        _, policy = self.sync(sessions=[data["session_id"]])
        self.assertEqual(len(policy["sessions"]), 1)
        payload, result = self.sync(mode="settlement")
        self.assertEqual(
            (result["grants"], result["revocations"], result["switch_fences"]), ([], [], [])
        )
        self.assertEqual(sync_openvpn(payload), result)
        self.assertIsNone(OpenVpnSession.objects.get().disconnected_at)
        self.node.refresh_from_db()
        previous_ack = self.node.applied_request_id
        self.sync(mode="settlement", applied_request_id=payload["request_id"])
        self.node.refresh_from_db()
        self.assertEqual(self.node.applied_request_id, previous_ack)
        registration.unbind_device(self.user, self.device.pk, binding["id"])
        self.assertEqual(self.sync(mode="settlement")[1]["switch_fences"], [])
        self.assertTrue(DeviceSwitch.objects.filter(completed_at__isnull=True).exists())

    def test_switch_needs_applied_withdrawal_and_exact_actual_closed_tuple(self):
        binding = self.enroll()["binding"]
        data, _ = self.admit(binding)
        registration.unbind_device(self.user, self.device.pk, binding["id"])
        request, result = self.sync(sessions=[data["session_id"]])
        self.assertEqual(result["grants"], [])
        self.assertEqual(result["revocations"], [dict(id=data["session_id"], client_id=17)])
        self.assertEqual(len(result["switch_fences"]), 1)
        self.sync(applied_request_id=request["request_id"])
        self.assertTrue(DeviceSwitch.objects.filter(completed_at__isnull=True).exists())
        self.sync(closed_sessions=[dict(id=data["session_id"], client_id=18)])
        self.assertTrue(DeviceSwitch.objects.filter(completed_at__isnull=True).exists())
        self.sync(closed_sessions=[dict(id=data["session_id"], client_id=17)])
        self.assertFalse(DeviceSwitch.objects.filter(completed_at__isnull=True).exists())
        self.assertIsNotNone(OpenVpnSession.objects.get().disconnected_at)
        self.cert.refresh_from_db()
        self.assertIsNone(self.cert.revoked_at)
        self.approve(self.b)
        rebound = self.enroll(self.b)["binding"]
        self.assertNotEqual(rebound["id"], binding["id"])
        with self.assertRaises(ApiError):
            admit_vpn(data)

    def test_fresh_instance_expires_authorization_but_only_verified_reset_proves_death(self):
        binding = self.enroll()["binding"]
        self.admit(binding)
        self.node.updated_at = timezone.now() - timedelta(seconds=11)
        self.node.save()
        self.sync(instance_id=secrets.token_hex(16))
        self.assertIsNone(OpenVpnSession.objects.get().disconnected_at)
        self.node.refresh_from_db()
        self.node.updated_at = timezone.now() - timedelta(seconds=11)
        self.node.save()
        self.sync(instance_id=secrets.token_hex(16), daemon_reset=True)
        self.assertIsNotNone(OpenVpnSession.objects.get().disconnected_at)

    def test_reissue_invalidates_old_binding_and_tickets_without_resetting_account(self):
        binding = self.enroll()["binding"]
        data, _ = self.admit(binding)
        newer = issue_certificate(self.user, self.device.pk, request_for()[1])
        self.assertNotEqual(newer.pk, self.cert.pk)
        self.assertIsNotNone(DeviceBinding.objects.get(pk=binding["id"]).revoked_at)
        self.assertTrue(DeviceSwitch.objects.filter(completed_at__isnull=True).exists())
        self.assertEqual(self.sync(sessions=[data["session_id"]])[1]["grants"], [])
        self.account_unchanged()


if __name__ == "__main__":
    raise SystemExit("Run via Django manage.py test")
