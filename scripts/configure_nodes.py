"""Create private self-hosted node configuration. Never overwrite or create passwords."""

import argparse
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
from datetime import UTC, datetime
from pathlib import Path


def server_files(directory, allowed_owner):
    """Copy public CA and server identity only; never open the CA private key."""
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID

    directory = directory.absolute()
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("PKI must be an existing private directory")
    if os.name != "nt":
        info = directory.stat()
        if info.st_uid not in {os.geteuid(), allowed_owner} or info.st_mode & 0o077:
            raise ValueError("PKI requires owner-only directory permissions")
    files = {}
    for name in ("ca.crt", "server.crt", "server.key"):
        path = directory / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("PKI requires regular files, no symlinks")
        if os.name != "nt" and (
            info.st_uid not in {os.geteuid(), allowed_owner} or info.st_mode & 0o077
        ):
            raise ValueError("PKI files require owner-only permissions")
        files[name] = path.read_bytes()
    ca = x509.load_pem_x509_certificate(files["ca.crt"])
    certificate = x509.load_pem_x509_certificate(files["server.crt"])
    try:
        certificate.verify_directly_issued_by(ca)
    except InvalidSignature as error:
        raise ValueError("OpenVPN server certificate was not signed by this CA") from error
    key = serialization.load_pem_private_key(files["server.key"], password=None)

    def public(value):
        return value.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    if public(key.public_key()) != public(certificate.public_key()):
        raise ValueError("OpenVPN server certificate/key mismatch")
    now = datetime.now(UTC)
    if any(
        not item.not_valid_before_utc <= now < item.not_valid_after_utc
        for item in (ca, certificate)
    ):
        raise ValueError("OpenVPN certificate is not currently valid")
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Signing certificate is not a CA")
    if (
        ExtendedKeyUsageOID.SERVER_AUTH
        not in certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    ):
        raise ValueError("OpenVPN server certificate lacks server authentication usage")
    return files


def configure(args):
    if args.output.is_symlink():
        raise ValueError("Output directory must not be a symlink")
    folder = args.output.resolve()
    if folder.exists() and any(folder.iterdir()):
        raise ValueError(
            "Output directory is not empty; existing configuration is never overwritten"
        )
    if not re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):[0-9]{1,5}", args.control_url):
        raise ValueError(
            "Use loopback HTTP for control, or a local endpoint of a verified TLS tunnel"
        )
    if not 1024 <= args.proxy_port <= 65535:
        raise ValueError("Proxy port must be between 1024 and 65535")
    if not 1 <= int(args.control_url.rsplit(":", 1)[1]) <= 65535:
        raise ValueError("Invalid control port")
    if args.vpn_port is not None and not 1 <= args.vpn_port <= 65535:
        raise ValueError("Invalid VPN listen port")
    endpoint = args.proxy_endpoint or f"127.0.0.1:{args.proxy_port}"
    if not re.fullmatch(r"[a-zA-Z0-9.-]+:[0-9]{1,5}", endpoint):
        raise ValueError("Invalid proxy endpoint")
    host, port = endpoint.rsplit(":", 1)
    if not 1 <= int(port) <= 65535:
        raise ValueError("Invalid proxy endpoint port")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback and not args.proxy_tls:
        raise ValueError(
            "Remote proxy endpoint requires --proxy-tls and an actual external TLS tunnel"
        )
    if bool(args.vpn_endpoint) != bool(args.egress):
        raise ValueError("Provide --vpn-endpoint and --egress together")
    service = proxy_service = None
    if bool(args.service_user) != bool(args.proxy_user):
        raise ValueError("Provide both --service-user and a distinct --proxy-user for deployment")
    if args.service_user:
        if os.name == "nt" or os.geteuid() != 0:
            raise ValueError("--service-user requires Linux root")
        import pwd

        try:
            service = pwd.getpwnam(args.service_user)
            proxy_service = pwd.getpwnam(args.proxy_user)
        except KeyError:
            raise ValueError("Unknown management or Proxy service account") from None
        if 0 in (service.pw_uid, proxy_service.pw_uid) or service.pw_uid == proxy_service.pw_uid:
            raise ValueError("Management and Proxy require distinct nonroot service accounts")
    if bool(args.vpn_endpoint) != bool(args.pki_dir):
        raise ValueError("Provide --pki-dir with --vpn-endpoint; initialize the manager PKI first")
    token = secrets.token_hex(32)
    manager_lines = [
        f"MASKPROXY_NODE_TOKEN={token}",
        f"MASKPROXY_COOKIE_SECURE={int(args.secure_cookie)}",
    ]
    if args.pki_dir:
        pki_path = str(args.pki_dir.absolute())
        if any(char in pki_path for char in "\r\n"):
            raise ValueError("PKI path must not contain line breaks")
        manager_lines.append(f"MASKPROXY_OPENVPN_PKI_DIR={pki_path}")
    if args.data_dir:
        data_dir = str(args.data_dir.resolve())
        if any(char in data_dir for char in "\r\n"):
            raise ValueError("Data directory must not contain line breaks")
        manager_lines.append(f"MASKPROXY_DATA_DIR={data_dir}")
    files = {
        "manager.env": ("\n".join(manager_lines) + "\n").encode(),
        "proxy.json": (
            json.dumps(
                dict(
                    host="127.0.0.1",
                    port=args.proxy_port,
                    control_url=args.control_url,
                    node_token=token,
                    endpoint=endpoint,
                    tls_terminated=args.proxy_tls,
                    proxy_protocol=args.proxy_tls,
                    allow_private=False,
                ),
                indent=2,
            )
            + "\n"
        ).encode(),
    }
    if args.vpn_endpoint:
        if os.name == "nt":
            raise ValueError("Generate VPN configuration inside Linux/WSL")
        if not re.fullmatch(r"[a-zA-Z0-9.-]+:[0-9]{1,5}", args.vpn_endpoint):
            raise ValueError("Invalid OpenVPN endpoint")
        if not 1 <= int(args.vpn_endpoint.rsplit(":", 1)[1]) <= 65535:
            raise ValueError("Invalid OpenVPN endpoint port")
        if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", args.egress) or args.egress == "mpov0":
            raise ValueError("Invalid egress interface")
        address = ipaddress.IPv4Interface(args.server_address)
        if not 16 <= address.network.prefixlen <= 24 or address.ip != address.network[1]:
            raise ValueError("Invalid VPN address pool")
        files.update(server_files(args.pki_dir, service.pw_uid if service else os.geteuid()))
        files["openvpn.json"] = (
            json.dumps(
                dict(
                    interface="mpov0",
                    egress_interface=args.egress,
                    server_address=str(address),
                    private_key_file=str(folder / "server.key"),
                    ca_file=str(folder / "ca.crt"),
                    certificate_file=str(folder / "server.crt"),
                    protocol=args.vpn_protocol,
                    listen_port=args.vpn_port or int(args.vpn_endpoint.rsplit(":", 1)[1]),
                    endpoint=args.vpn_endpoint,
                    control_url=args.control_url,
                    node_token=token,
                    dns="1.1.1.1",
                    nat=True,
                    allow_private=False,
                ),
                indent=2,
            )
            + "\n"
        ).encode()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    if service:
        os.chown(folder, 0, service.pw_gid)
        folder.chmod(0o750)
    else:
        folder.chmod(0o700)
    for name, data in files.items():
        path = folder / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        if service and name == "proxy.json":
            os.chown(path, proxy_service.pw_uid, service.pw_gid)
    print("Created private configuration in " + str(folder))
    print("Files: " + ", ".join(files))
    print("No administrator or password was created. Use manage.py bootstrap_admin separately.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "data/node-configs",
    )
    parser.add_argument("--control-url", default="http://127.0.0.1:8080")
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--proxy-port", type=int, default=1080)
    parser.add_argument("--proxy-endpoint")
    parser.add_argument("--proxy-tls", action="store_true")
    parser.add_argument("--vpn-endpoint")
    parser.add_argument("--vpn-port", type=int)
    parser.add_argument("--egress")
    parser.add_argument("--server-address", default="10.78.0.1/24")
    parser.add_argument("--pki-dir", type=Path)
    parser.add_argument("--vpn-protocol", choices=("udp", "tcp"), default="udp")
    parser.add_argument("--service-user")
    parser.add_argument("--proxy-user")
    parser.add_argument("--secure-cookie", action="store_true")
    args = parser.parse_args()
    try:
        configure(args)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, "Configuration failed: " + str(error) + "\n")


if __name__ == "__main__":
    main()
