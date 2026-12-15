"""Test-only software registrar driving a real standard OpenVPN client.

Private inputs arrive on stdin; this is not the protected desktop product tool.
The existing binding is mandatory. Reconnect never enrolls or claims a free slot.
"""

import base64
import json
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

STOP = False


class AuthorizationEnded(Exception):
    def __init__(self, code):
        self.code = code if re.fullmatch(r"[a-z_]{1,64}", code) else "authorization_ended"


def stop(_signal, _frame):
    global STOP
    STOP = True


def post(url, payload):
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "X-Maskproxy-Request": "1"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(request, timeout=2)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        data = json.loads(response.read(8193))
        if response.status != 200:
            raise ValueError(data.get("error", {}).get("code", "authorization_unavailable"))
        return data


def credentials(data, profile_key, device_key):
    deadline = time.monotonic() + 20
    while not STOP:
        try:
            challenge = post(
                data["control_url"] + "/device-auth/challenge",
                dict(
                    device_id=data["device_id"],
                    serial=data["serial"],
                    purpose="ticket",
                    public_key=device_key.public_key()
                    .public_bytes(
                        serialization.Encoding.PEM,
                        serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    .decode(),
                    label="Native software fixture",
                    platform="linux",
                    key_protection="software",
                    binding_id=data["binding_id"],
                ),
            )
            message = b"maskproxy-device-proof-v1\n" + challenge["challenge"].encode("ascii")
            return post(
                data["control_url"] + "/device-auth/ticket",
                dict(
                    challenge=challenge["challenge"],
                    profile_signature=base64.b64encode(
                        profile_key.sign(message, ec.ECDSA(hashes.SHA256()))
                    ).decode(),
                    device_signature=base64.b64encode(
                        device_key.sign(message, ec.ECDSA(hashes.SHA256()))
                    ).decode(),
                ),
            )
        except (ValueError, OSError) as error:
            if isinstance(error, ValueError) and str(error) in (
                "device_unbound",
                "stale_device_generation",
                "certificate_revoked",
                "invalid_device_proof",
                "device_switch_pending",
            ):
                raise AuthorizationEnded(str(error)) from None
            if time.monotonic() >= deadline:
                raise RuntimeError("Device fixture authorization unavailable") from None
            time.sleep(0.1)
    raise RuntimeError("Device fixture stopped")


def main():
    data = json.load(sys.stdin)
    configuration = Path(data["config"])
    profile = configuration.read_text()
    key = re.search(r"<key>\s*(.*?)\s*</key>", profile, re.S).group(1)
    profile_key = serialization.load_pem_private_key(key.encode(), password=None)
    device_key = serialization.load_pem_private_key(data["device_key"].encode(), password=None)
    address = configuration.parent / ("client-" + secrets.token_hex(8) + ".sock")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    process, connection = None, None
    try:
        listener.bind(str(address))
        address.chmod(0o600)
        listener.listen(1)
        listener.settimeout(10)
        process = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                data["namespace"],
                "openvpn",
                "--config",
                str(configuration),
                "--disable-dco",
                "--auth-user-pass",
                "--auth-nocache",
                "--management",
                str(address),
                "unix",
                "--management-client",
                "--management-query-passwords",
                "--management-hold",
            ]
        )
        connection, _ = listener.accept()
        connection.settimeout(0.05)
        connection.sendall(b"hold release\n")
        buffer = b""
        while not STOP and process.poll() is None:
            try:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                buffer += chunk
            except TimeoutError:
                continue
            if len(buffer) > 256 * 1024:
                raise RuntimeError("Fixture management exceeded bound")
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                line = raw.decode("utf-8").rstrip("\r")
                if line.startswith(">HOLD:"):
                    # --management-hold persists after RESTART/SIGUSR1. Each
                    # explicit reconnect must release its own hold as well.
                    connection.sendall(b"hold release\n")
                if line == ">PASSWORD:Need 'Auth' username/password":
                    ticket = credentials(data, profile_key, device_key)
                    # Protocol-generated values have no quote/control characters.
                    if not re.fullmatch(
                        r"mpd_[a-f0-9]{32}", ticket["username"]
                    ) or not re.fullmatch(r"[a-f0-9]{64}", ticket["password"]):
                        raise RuntimeError("Invalid fixture credential")
                    connection.sendall(
                        (
                            'username "Auth" '
                            + ticket["username"]
                            + '\npassword "Auth" '
                            + ticket["password"]
                            + "\n"
                        ).encode("ascii")
                    )
    finally:
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if connection:
            connection.close()
        listener.close()
        address.unlink(missing_ok=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        main()
    except AuthorizationEnded as error:
        print("Native client authorization rejected: " + error.code, flush=True)
        sys.exit(1)
    except Exception as error:
        print("Native client fixture stopped: " + type(error).__name__, flush=True)
        sys.exit(1)
