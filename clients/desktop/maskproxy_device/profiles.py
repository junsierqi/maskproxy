"""Strict import of MaskProxy's exported profile, never arbitrary OpenVPN code."""

import base64
import binascii
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID

from .errors import ClientError
from .origin import canonical_host

MAX_PROFILE_BYTES = 128 * 1024
MAX_LINE_BYTES = 4096
MAX_PEM_BYTES = 16384
FIXED_OPTIONS = (
    "client",
    "dev tun",
    "nobind",
    "persist-key",
    "persist-tun",
    "remote-cert-tls server",
    "verify-x509-name maskproxy-server name",
    "tls-version-min 1.2",
    "allow-compression no",
    "tun-mtu 1280",
    "auth-retry nointeract",
    "verb 3",
)
FIXED_BY_NAME = {line.split()[0]: line for line in FIXED_OPTIONS}


@dataclass(frozen=True, slots=True)
class Profile:
    device_id: str
    serial: str
    host: str
    port: int
    protocol: str
    ca_pem: bytes = field(repr=False)
    certificate_pem: bytes = field(repr=False)
    private_key_pem: bytes = field(repr=False)
    private_key: ec.EllipticCurvePrivateKey = field(repr=False, compare=False)

    def configuration(self):
        """Rebuild only accepted options; callers must store this as a secret."""
        lines = [*FIXED_OPTIONS[:2], f"proto {self.protocol}", f"remote {self.host} {self.port}"]
        lines.extend(FIXED_OPTIONS[2:])
        for tag, pem in (
            ("ca", self.ca_pem),
            ("cert", self.certificate_pem),
            ("key", self.private_key_pem),
        ):
            lines.extend((f"<{tag}>", pem.decode("ascii").strip(), f"</{tag}>"))
        return "\n".join(lines) + "\n"


def _structure(data):
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_PROFILE_BYTES:
        raise ValueError
    text = data.decode("utf-8-sig").replace("\r\n", "\n")
    if not text.isascii() or any(ord(c) < 32 and c not in "\n\t" for c in text):
        raise ValueError
    if "\x7f" in text:
        raise ValueError
    lines = text.split("\n")
    if len(lines) > 2048 or any(len(line) > MAX_LINE_BYTES for line in lines):
        raise ValueError
    options, blocks = {}, {}
    active, contents = None, []
    for raw in lines:
        line = raw.strip()
        if active:
            if line == f"</{active}>":
                pem = ("\n".join(contents) + "\n").encode("ascii")
                if not 1 <= len(pem) <= MAX_PEM_BYTES:
                    raise ValueError
                blocks[active] = pem
                active = None
            else:
                contents.append(line)
            continue
        if not line or line.startswith(("#", ";")):
            continue
        if line in ("<ca>", "<cert>", "<key>"):
            active = line[1:-1]
            if active in blocks:
                raise ValueError
            contents = []
            continue
        words = line.split()
        name = words[0]
        if name in options:
            raise ValueError
        normalized = " ".join(words)
        if name in FIXED_BY_NAME:
            if normalized != FIXED_BY_NAME[name]:
                raise ValueError
        elif name == "proto":
            if words not in (["proto", "udp"], ["proto", "tcp-client"]):
                raise ValueError
        elif name == "remote":
            if len(words) != 3 or not re.fullmatch(r"[0-9]{1,5}", words[2]):
                raise ValueError
            if not 1 <= int(words[2]) <= 65535:
                raise ValueError
            # Current browser exporter supports IPv4/DNS only.
            if ":" in canonical_host(words[1]):
                raise ValueError
        else:
            raise ValueError
        options[name] = words
    if active or set(blocks) != {"ca", "cert", "key"}:
        raise ValueError
    if set(options) != {*FIXED_BY_NAME, "proto", "remote"}:
        raise ValueError
    return options, blocks


def _pem_der(pem, label):
    lines = pem.decode("ascii").splitlines()
    if (
        len(lines) < 3
        or lines[0] != f"-----BEGIN {label}-----"
        or lines[-1] != f"-----END {label}-----"
        or any(not re.fullmatch(r"[A-Za-z0-9+/=]{1,64}", line) for line in lines[1:-1])
    ):
        raise ValueError
    encoded = "".join(lines[1:-1])
    der = base64.b64decode(encoded, validate=True)
    if base64.b64encode(der).decode("ascii") != encoded:
        raise ValueError
    return der


def _p256(key):
    if not isinstance(
        key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)
    ) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError


def _certificate(pem, now):
    der = _pem_der(pem, "CERTIFICATE")
    cert = x509.load_der_x509_certificate(der)
    if cert.public_bytes(serialization.Encoding.DER) != der:
        raise ValueError
    _p256(cert.public_key())
    if cert.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256:
        raise ValueError
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError
    for extension in cert.extensions:
        if extension.critical and not isinstance(
            extension.value, (x509.BasicConstraints, x509.KeyUsage)
        ):
            raise ValueError
    return cert


def parse_profile(data, *, now=None):
    """Validate public identity and inline key; no I/O, enrollment or trust discovery."""
    try:
        options, blocks = _structure(data)
        now = datetime.now(UTC) if now is None else now
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError
        ca = _certificate(blocks["ca"], now)
        cert = _certificate(blocks["cert"], now)
        ca.verify_directly_issued_by(ca)
        cert.verify_directly_issued_by(ca)
        ca_bc = ca.extensions.get_extension_for_class(x509.BasicConstraints)
        cert_bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        ca_usage = ca.extensions.get_extension_for_class(x509.KeyUsage)
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
        if (
            not ca_bc.critical
            or not ca_bc.value.ca
            or ca_bc.value.path_length != 0
            or not ca_usage.critical
            or not ca_usage.value.key_cert_sign
            or not ca_usage.value.crl_sign
            or not cert_bc.critical
            or cert_bc.value.ca
            or not usage.critical
            or not usage.value.digital_signature
            or usage.value.key_cert_sign
            or usage.value.crl_sign
            or list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
            != [ExtendedKeyUsageOID.CLIENT_AUTH]
        ):
            raise ValueError
        names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if (
            len(cert.subject) != 1
            or len(names) != 1
            or not re.fullmatch(r"[a-f0-9]{32}", names[0].value)
        ):
            raise ValueError
        key_der = _pem_der(blocks["key"], "PRIVATE KEY")
        key = serialization.load_der_private_key(key_der, password=None)
        _p256(key)
        if (
            key.public_key().public_numbers() != cert.public_key().public_numbers()
            or key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            != key_der
        ):
            raise ValueError
        return Profile(
            device_id=names[0].value,
            serial=format(cert.serial_number, "x"),
            host=canonical_host(options["remote"][1]),
            port=int(options["remote"][2]),
            protocol=options["proto"][1],
            ca_pem=ca.public_bytes(serialization.Encoding.PEM),
            certificate_pem=cert.public_bytes(serialization.Encoding.PEM),
            private_key_pem=key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            private_key=key,
        )
    except (
        ValueError,
        TypeError,
        UnicodeError,
        binascii.Error,
        InvalidSignature,
        UnsupportedAlgorithm,
        x509.ExtensionNotFound,
        x509.DuplicateExtension,
        x509.UnsupportedGeneralNameType,
        x509.InvalidVersion,
    ):
        raise ClientError(
            "invalid_profile",
            "Import an unmodified, valid MaskProxy profile with its matching inline private key.",
        ) from None
