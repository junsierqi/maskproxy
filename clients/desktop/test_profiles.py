"""Actual PKI/import tests; hostile-input fixtures do not claim VPN or TPM coverage."""

import base64
import re
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "manager"))
from control import pki  # noqa: E402
from maskproxy_device.errors import ClientError  # noqa: E402
from maskproxy_device.origin import ControlOrigin  # noqa: E402
from maskproxy_device.profiles import MAX_PROFILE_BYTES, parse_profile  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def der_pem(der):
    encoded = base64.b64encode(der).decode()
    lines = "\n".join(encoded[i : i + 64] for i in range(0, len(encoded), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----"


def browser_export(ca, cert, key, *, host="vpn.example.com", port=1194, protocol="udp"):
    """Read the real exporter option list; reject unexpected new dynamic expressions.

    Static options are not duplicated from the parser. Three connection variables
    and inline credential expressions are supplied as the browser would do.
    """
    source = (ROOT / "web/src/lib/vpn.ts").read_text(encoding="utf-8")
    exporter = source.split("export function openVpnConfiguration(", 1)[1]
    array = exporter.split("return [", 1)[1].split("].join", 1)[0]
    values = {
        "'proto ' + (profile.protocol === 'tcp' ? 'tcp-client' : 'udp')": f"proto {protocol}",
        "'remote ' + host + ' ' + port": f"remote {host} {port}",
        "profile.ca_certificate_pem.trim()": pem(ca).strip(),
        "profile.certificate_pem.trim()": pem(cert).strip(),
        "privateKey.trim()": pki.key_pem(key).decode().strip(),
    }
    lines = []
    for raw in array.splitlines():
        expression = raw.strip().removesuffix(",")
        if not expression:
            continue
        if re.fullmatch(r"'[^'\\]*'", expression):
            lines.append(expression[1:-1])
        elif expression in values:
            lines.append(values[expression])
        else:
            raise AssertionError("Browser exporter changed; inspect compatibility before accepting")
    return "\n".join(lines).encode()


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.now = datetime.now(UTC).replace(microsecond=0)
        cls.device_id = "ad" * 16
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.ca_key = ec.generate_private_key(ec.SECP256R1())
        cls.ca = pki.certificate(
            pki.name("MaskProxy private CA"),
            cls.ca_key.public_key(),
            pki.name("MaskProxy private CA"),
            cls.ca_key,
            cls.now,
            cls.now + timedelta(days=365),
            ca=True,
        )
        cls.cert = cls.issue()
        cls.data = browser_export(cls.ca, cls.cert, cls.key)

    @classmethod
    def issue(
        cls,
        *,
        key=None,
        issuer=None,
        signing_key=None,
        name=None,
        now=None,
        expires=None,
        ca=False,
        server=False,
    ):
        return pki.certificate(
            pki.name(name or cls.device_id),
            (key or cls.key).public_key(),
            (issuer or cls.ca).subject,
            signing_key or cls.ca_key,
            now or cls.now,
            expires or cls.now + timedelta(days=10),
            ca=ca,
            server=server,
        )

    def reject(self, data):
        with self.assertRaises(ClientError) as result:
            parse_profile(data, now=self.now)
        self.assertEqual(result.exception.code, "invalid_profile")
        self.assertIsNone(result.exception.__cause__)
        self.assertNotIn("PRIVATE KEY", str(result.exception))
        self.assertNotIn("secret-sentinel", repr(result.exception))

    def replace_block(self, tag, content):
        return re.sub(
            rb"<" + tag.encode() + rb">.*?</" + tag.encode() + rb">",
            lambda _: f"<{tag}>\n{content.strip()}\n</{tag}>".encode(),
            self.data,
            flags=re.S,
        )

    def test_actual_browser_options_and_manager_issued_identity_roundtrip(self):
        profile = parse_profile(self.data)
        self.assertEqual(profile.device_id, self.device_id)
        self.assertEqual(profile.serial, format(self.cert.serial_number, "x"))
        self.assertEqual(
            profile.private_key.public_key().public_numbers(),
            self.key.public_key().public_numbers(),
        )
        self.assertEqual(
            profile.certificate_pem, self.cert.public_bytes(serialization.Encoding.PEM)
        )
        second = parse_profile(profile.configuration().encode())
        self.assertEqual(second, profile)

    def test_tcp_numeric_endpoint_and_uppercase_dns_canonicalization(self):
        for host, canonical in (
            ("203.0.113.6", "203.0.113.6"),
            ("VPN.Example.COM", "vpn.example.com"),
        ):
            with self.subTest(host=host):
                profile = parse_profile(
                    browser_export(
                        self.ca, self.cert, self.key, host=host, port=65535, protocol="tcp-client"
                    )
                )
                self.assertEqual(
                    (profile.host, profile.port, profile.protocol), (canonical, 65535, "tcp-client")
                )

    def test_bom_crlf_comments_and_safe_whitespace_normalize(self):
        altered = b"\xef\xbb\xbf# exported file\r\n; comment\r\n" + self.data.replace(
            b"dev tun", b"dev\ttun"
        ).replace(b"\n", b"\r\n")
        self.assertEqual(parse_profile(altered), parse_profile(self.data))

    def test_sensitive_material_not_in_object_repr(self):
        profile = parse_profile(self.data)
        self.assertNotIn("PRIVATE KEY", repr(profile))
        self.assertNotIn(
            base64.b64encode(self.key.private_numbers().private_value.to_bytes(32, "big")).decode(),
            repr(profile),
        )
        self.assertNotIn("CERTIFICATE", repr(profile))

    def test_executable_and_auth_or_management_directives_rejected(self):
        for option in (
            "up secret-sentinel",
            "down secret-sentinel",
            "plugin secret-sentinel",
            "script-security 2",
            "config secret-sentinel",
            "management 127.0.0.1 1234",
            "auth-user-pass secret-sentinel",
            "auth-token secret-sentinel",
            "setenv UV_URL secret-sentinel",
            "cd /tmp",
            "daemon",
            "user root",
            "route-up secret-sentinel",
            "tls-verify secret-sentinel",
            "log secret-sentinel",
            "redirect-gateway def1",
            "route 0.0.0.0 0.0.0.0",
            "pkcs11-providers secret-sentinel",
            "ignore-unknown-option up",
            "pull-filter ignore auth-token",
            "remote-random",
            "<connection>",
            "--up secret-sentinel",
            'remote "vpn.example.com" 1194',
        ):
            with self.subTest(option=option.split()[0]):
                self.reject(self.data + b"\n" + option.encode())

    def test_changed_safe_option_missing_option_and_duplicates_rejected(self):
        for old, new in (
            (b"dev tun", b"dev tap"),
            (b"tls-version-min 1.2", b"tls-version-min 1.0"),
            (b"allow-compression no", b"allow-compression yes"),
            (b"verb 3", b"verb 9"),
            (b"nobind\n", b""),
            (b"remote-cert-tls server", b"remote-cert-tls client"),
            (b"dev tun", b"dev tun\ndev tun"),
            (b"verb 3", b"verb 3 # comment"),
        ):
            with self.subTest(option=old.split()[0]):
                self.reject(self.data.replace(old, new))

    def test_ambiguous_or_extra_inline_blocks_and_external_keys_rejected(self):
        for data in (
            self.data + b"\n<ca>\nx\n</ca>",
            self.data.replace(b"</key>", b""),
            self.data.replace(b"<key>", b"<KEY>"),
            self.data + b"\n</key>",
            self.data + b"\nca secret-sentinel",
            self.replace_block("key", pem(self.cert)),
        ):
            self.reject(data)

    def test_port_host_and_protocol_injection_rejected(self):
        for remote in (
            "vpn.example.com 0",
            "vpn.example.com 65536",
            "vpn.example.com +1194",
            "vpn.example.com 1194 udp",
            "-danger 1194",
            "vpn..example 1194",
            "vpn.example.com. 1194",
            "0127.0.0.1 1194",
            "2130706433 1194",
            "0x7f000001 1194",
            "[::1] 1194",
            "vpn.example.com\\nup 1194",
            "user@vpn.example.com 1194",
        ):
            with self.subTest(remote=remote):
                self.reject(
                    self.data.replace(b"remote vpn.example.com 1194", f"remote {remote}".encode())
                )
        self.reject(self.data.replace(b"proto udp", b"proto tcp"))

    def test_byte_line_and_nesting_bounds_reject_without_state(self):
        for data in (
            b"",
            "text",
            b"\xff",
            b"#" * (MAX_PROFILE_BYTES + 1),
            self.data + b"\n#" + b"a" * 4096,
            b"\n" * 2049 + self.data,
            self.data + b"\n\x00",
            self.data + b"\x7f",
            self.data + b"\r",
            self.data + "\n＃secret-sentinel".encode(),
        ):
            self.reject(data)

    def test_wrong_private_key_and_wrong_curve_rejected(self):
        for key in (
            ec.generate_private_key(ec.SECP256R1()),
            ec.generate_private_key(ec.SECP384R1()),
            rsa.generate_private_key(public_exponent=65537, key_size=2048),
        ):
            self.reject(self.replace_block("key", pki.key_pem(key).decode()))

    def test_expired_and_not_yet_valid_certificates_rejected(self):
        for cert in (
            self.issue(expires=self.now),
            self.issue(now=self.now + timedelta(hours=1)),
            self.issue(expires=self.now - timedelta(seconds=1)),
        ):
            self.reject(self.replace_block("cert", pem(cert)))
        with self.assertRaises(ClientError):
            parse_profile(self.data, now=self.now.replace(tzinfo=None))

    def test_ca_expiry_boundary_and_self_signature_rejected(self):
        for ca in (
            pki.certificate(
                self.ca.subject,
                self.ca_key.public_key(),
                self.ca.subject,
                self.ca_key,
                self.now,
                self.now,
                ca=True,
            ),
            pki.certificate(
                self.ca.subject,
                self.ca_key.public_key(),
                self.ca.subject,
                ec.generate_private_key(ec.SECP256R1()),
                self.now,
                self.now + timedelta(days=20),
                ca=True,
            ),
        ):
            self.reject(self.replace_block("ca", pem(ca)))

    def test_wrong_issuer_signature_server_purpose_or_ca_leaf_rejected(self):
        other = ec.generate_private_key(ec.SECP256R1())
        for cert in (
            self.issue(signing_key=other),
            self.issue(server=True),
            self.issue(ca=True),
            self.issue(name="maskproxy-server"),
            self.issue(name="AB" * 16),
            self.issue(issuer=self.issue(name="other")),
        ):
            self.reject(self.replace_block("cert", pem(cert)))

    def test_certificate_missing_constraints_or_wrong_critical_extension_rejected(self):
        builder = (
            x509.CertificateBuilder()
            .subject_name(pki.name(self.device_id))
            .issuer_name(self.ca.subject)
            .public_key(self.key.public_key())
            .serial_number(99)
            .not_valid_before(self.now - timedelta(seconds=1))
            .not_valid_after(self.now + timedelta(hours=1))
        )
        no_extensions = builder.sign(self.ca_key, hashes.SHA256())
        self.reject(self.replace_block("cert", pem(no_extensions)))
        unknown = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), b"x"), critical=True
        ).sign(self.ca_key, hashes.SHA256())
        self.reject(self.replace_block("cert", pem(unknown)))

    def test_missing_client_eku_rejected(self):
        builder = (
            x509.CertificateBuilder()
            .subject_name(pki.name(self.device_id))
            .issuer_name(self.ca.subject)
            .public_key(self.key.public_key())
            .serial_number(100)
            .not_valid_before(self.now - timedelta(seconds=1))
            .not_valid_after(self.now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(self.cert.extensions.get_extension_for_class(x509.KeyUsage).value, True)
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                False,
            )
        )
        self.reject(self.replace_block("cert", pem(builder.sign(self.ca_key, hashes.SHA256()))))

    def test_concatenated_or_trailing_der_and_encrypted_or_sec1_key_rejected(self):
        cert_der = self.cert.public_bytes(serialization.Encoding.DER)
        wrong_pem = der_pem(cert_der + b"junk")
        for data in (
            self.replace_block("cert", pem(self.cert) + pem(self.cert)),
            self.replace_block("cert", wrong_pem),
            self.replace_block("cert", pem(self.cert).replace("\n", "\n!", 1)),
            self.replace_block(
                "key",
                self.key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.BestAvailableEncryption(b"secret-sentinel"),
                ).decode(),
            ),
            self.replace_block(
                "key",
                self.key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                ).decode(),
            ),
        ):
            self.reject(data)

    def test_unsupported_certificate_version_has_safe_typed_error(self):
        der = self.cert.public_bytes(serialization.Encoding.DER)
        marker = b"\xa0\x03\x02\x01\x02"
        self.assertIn(marker, der)
        altered = der.replace(marker, b"\xa0\x03\x02\x01\x03", 1)
        self.reject(self.replace_block("cert", der_pem(altered)))

    def test_signed_unsupported_general_name_has_safe_typed_error(self):
        for general_name in (b"\x30\x02\xa3\x00", b"\x30\x02\xa5\x00"):
            builder = (
                x509.CertificateBuilder()
                .subject_name(self.cert.subject)
                .issuer_name(self.ca.subject)
                .public_key(self.key.public_key())
                .serial_number(101)
                .not_valid_before(self.now - timedelta(seconds=1))
                .not_valid_after(self.now + timedelta(hours=1))
            )
            for extension in self.cert.extensions:
                builder = builder.add_extension(extension.value, extension.critical)
            builder = builder.add_extension(
                x509.UnrecognizedExtension(
                    x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME, general_name
                ),
                critical=False,
            )
            cert = builder.sign(self.ca_key, hashes.SHA256())
            self.reject(self.replace_block("cert", pem(cert)))


class OriginTests(unittest.TestCase):
    def test_explicit_https_canonical_origin_and_numeric_loopback(self):
        for raw, expected in (
            ("https://PORTAL.Example.COM/", "https://portal.example.com"),
            ("https://portal.example.com:443", "https://portal.example.com"),
            ("https://192.0.2.2:8443/", "https://192.0.2.2:8443"),
            ("https://xn--bcher-kva.example", "https://xn--bcher-kva.example"),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://[::1]:80/", "http://[::1]"),
            ("http://[0:0:0:0:0:0:0:1]:80/", "http://[::1]"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(ControlOrigin.parse(raw).value, expected)

    def test_origin_confusion_unsafe_schemes_and_resolver_tricks_rejected(self):
        for value in (
            None,
            "",
            " https://example.com",
            "https://example.com\n",
            "https://example.com\t",
            "http://example.com",
            "http://localhost",
            "http://127.0.0.2",
            "http://127.1",
            "http://2130706433",
            "http://0x7f000001",
            "https://a@evil.example",
            "https://a:b@evil.example",
            "https://example.com?",
            "https://example.com#",
            "https://example.com/api",
            "https://example.com//",
            "https://example.com\\@evil.example",
            "https://example.com%2fevil",
            "https://[::1%25eth0]",
            "file:///tmp/a",
            "//example.com",
            "https://example.com:",
            "https://example.com:0",
            "https://example.com:65536",
            "https://example.com:0443",
            "https://example.com.",
            "https://example..com",
            "https://-bad.example",
            "https://bad_.example",
            "https://bücher.example",
            "https://0127.0.0.1",
            "https://0x7f.0.0.1",
            "https://" + "a" * 513,
        ):
            with self.subTest(value=value):
                with self.assertRaises(ClientError) as result:
                    ControlOrigin.parse(value)
                self.assertEqual(result.exception.code, "invalid_control_origin")
                self.assertIsNone(result.exception.__cause__)

    def test_origin_does_not_resolve_or_read_profile(self):
        # An intentionally nonexistent name is a valid explicit TLS origin;
        # resolution/certificate checks belong to the later HTTP transport.
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS")) as resolve:
            self.assertEqual(
                ControlOrigin.parse("https://no-such-host.invalid").value,
                "https://no-such-host.invalid",
            )
            resolve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
