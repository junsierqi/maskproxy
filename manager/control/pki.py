"""Private local OpenVPN CA. Sign public CSRs; never receive a client private key."""

import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.conf import settings


def pki_directory():
    return Path(
        getattr(
            settings,
            "OPENVPN_PKI_DIR",
            os.environ.get("MASKPROXY_OPENVPN_PKI_DIR", settings.DATA_DIR / "openvpn-pki"),
        )
    )


def private_read(path):
    path = Path(path)
    info = path.lstat()
    parent = path.parent.stat()
    if not stat.S_ISREG(info.st_mode) or (
        os.name != "nt"
        and (
            info.st_uid != os.geteuid()
            or parent.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or parent.st_mode & 0o022
        )
    ):
        raise ValueError("PKI files must be regular owner-only files in a private directory")
    return path.read_bytes()


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def key_pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def certificate(subject, key, issuer, issuer_key, now, expires, *, ca=False, server=False):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(expires)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False
        )
    )
    if not ca:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            False,
        )
    return builder.sign(issuer_key, hashes.SHA256())


def initialize(directory):
    directory = Path(directory)
    # A partial initialization is intentionally left for operator inspection, never overwritten.
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = name("MaskProxy private CA")
    ca = certificate(
        ca_name, ca_key.public_key(), ca_name, ca_key, now, now + timedelta(days=3650), ca=True
    )
    server_key = ec.generate_private_key(ec.SECP256R1())
    server = certificate(
        name("maskproxy-server"),
        server_key.public_key(),
        ca_name,
        ca_key,
        now,
        now + timedelta(days=365),
        server=True,
    )
    for filename, data in {
        "ca.key": key_pem(ca_key),
        "ca.crt": ca.public_bytes(serialization.Encoding.PEM),
        "server.key": key_pem(server_key),
        "server.crt": server.public_bytes(serialization.Encoding.PEM),
    }.items():
        write_new(directory / filename, data)
    return ca


def load_authority():
    directory = pki_directory()
    ca = x509.load_pem_x509_certificate(private_read(directory / "ca.crt"))
    key = serialization.load_pem_private_key(private_read(directory / "ca.key"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or (
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        != ca.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ):
        raise ValueError("CA key and certificate do not match")
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Signing certificate is not a CA")
    now = datetime.now(UTC)
    if not ca.not_valid_before_utc <= now < ca.not_valid_after_utc:
        raise ValueError("CA certificate is outside its validity period")
    return ca, key


def revocation_list(certificates):
    ca, key = load_authority()
    now = datetime.now(UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.subject)
        .last_update(now)
        .next_update(min(now + timedelta(days=7), ca.not_valid_after_utc))
    )
    for item in certificates:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(int(item.serial, 16))
            .revocation_date(item.revoked_at)
            .build()
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
