"""Standalone socket child: synthetic protocol, not an actual OpenVPN client."""

import hashlib
import json
import socket
import sys
from pathlib import Path


def main():
    mode, result = sys.argv[1], Path(sys.argv[2])
    data = json.load(sys.stdin)
    address = data["address"]
    if mode == "wrong8":
        sizes = []
        for _ in range(8):
            with socket.socket(
                socket.AF_UNIX if isinstance(address, str) else socket.AF_INET, socket.SOCK_STREAM
            ) as peer:
                peer.settimeout(5)
                peer.connect(address if isinstance(address, str) else tuple(address))
                result.with_suffix(".ready").write_text("ready")
                sizes.append(len(peer.recv(1024)))
        result.write_text(json.dumps(dict(received=sizes)))
        return
    connection = socket.socket(
        socket.AF_UNIX if isinstance(address, str) else socket.AF_INET, socket.SOCK_STREAM
    )
    connection.settimeout(5)
    connection.connect(address if isinstance(address, str) else tuple(address))
    result.with_suffix(".ready").write_text("ready")
    if mode == "wrong":
        reply = connection.recv(1024)
        result.write_text(json.dumps(dict(received=len(reply))))
        connection.close()
        return
    try:
        connection.sendall(b">INFO:Fixture\r\n>HOLD:Waiting for hold release:0\r\n")
    except ConnectionError:
        result.write_text(json.dumps(dict(size=0, sha256=hashlib.sha256(b"").hexdigest())))
        connection.close()
        return
    buffer, received = b"", b""

    def command():
        nonlocal buffer, received
        while b"\n" not in buffer:
            chunk = connection.recv(4096)
            if not chunk:
                raise EOFError
            buffer += chunk
            received += chunk
            if len(buffer) > 8192:
                raise ValueError
        line, buffer = buffer.split(b"\n", 1)
        return line

    try:
        if command() != b"state on":
            raise ValueError
        if mode == "hold":
            while connection.recv(4096):
                pass
        else:
            if command() != b"hold release":
                raise ValueError
            connection.sendall(b">PASSWORD:Need 'Auth' username/password\r\n")
            if not command().startswith(b'username "Auth" mpd_'):
                raise ValueError
            if not command().startswith(b'password "Auth" '):
                raise ValueError
            connection.sendall(b">STATE:1,CONNECTED,SUCCESS,10.0.0.2,127.0.0.1,9\r\n")
            while connection.recv(4096):
                pass
    except (EOFError, ConnectionError):
        pass
    result.write_text(
        json.dumps(dict(size=len(received), sha256=hashlib.sha256(received).hexdigest()))
    )
    connection.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        Path(sys.argv[2]).write_text(json.dumps(dict(fixture_error=type(error).__name__)))
        raise
