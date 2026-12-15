"""Bounded UDP echo diagnostics. No routes, server, credentials or dependencies."""

import argparse
import ipaddress
import json
import math
import secrets
import selectors
import socket
import struct
import time
from contextlib import ExitStack
from pathlib import Path

MAX_PACKETS = 100_000
MAX_TRACE_RECEIVES = 2 * MAX_PACKETS


def _parameters(host, port, duration, interval, payload_size, drain, late_ms):
    if not isinstance(host, str) or "%" in host:
        raise ValueError("A numeric unicast IP address without a zone is required")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("A numeric unicast IP address is required") from None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255":
        raise ValueError("A numeric unicast destination is required")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Port must be an integer from 1 to 65535")
    for name, value, low, high in (
        ("duration", duration, 0.05, 3600),
        ("interval", interval, 0.001, 60),
        ("drain", drain, 0.05, 10),
        ("late_ms", late_ms, 1, 30_000),
    ):
        if type(value) not in (int, float) or not math.isfinite(value) or not low <= value <= high:
            raise ValueError(f"{name} is outside its finite diagnostic bounds")
    if type(payload_size) is not int or not 24 <= payload_size <= 1200:
        raise ValueError("UDP payload must be 24 to 1200 bytes")
    expected = math.ceil(duration / interval)
    if expected > MAX_PACKETS:
        raise ValueError("Diagnostic exceeds the 100000 packet limit")
    return address, expected


def _quantiles(values):
    ordered = sorted(values)
    if not ordered:
        return dict(p50=None, p95=None, p99=None, maximum=None)
    return {
        **{f"p{p}": ordered[math.ceil(p / 100 * len(ordered)) - 1] for p in (50, 95, 99)},
        "maximum": ordered[-1],
    }


def udp_probe(
    host,
    port,
    *,
    duration=6,
    interval=0.02,
    payload_size=128,
    drain=1,
    late_ms=150,
    include_trace=False,
):
    address, expected = _parameters(host, port, duration, interval, payload_size, drain, late_ms)
    tag = secrets.token_bytes(16)
    padding = b"p" * (payload_size - 24)
    sent, received, receive_trace = {}, {}, []
    attempted = duplicate = invalid = reordered = send_errors = receive_errors = 0
    trace_truncated = 0
    greatest_sequence = -1
    max_send_lag_ms = 0.0
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    with socket.socket(family, socket.SOCK_DGRAM) as connection:
        connection.setblocking(False)
        connection.connect((str(address), port))
        with selectors.DefaultSelector() as selector:
            selector.register(connection, selectors.EVENT_READ)
            started = time.monotonic()
            send_deadline = started + duration
            deadline = send_deadline + drain
            next_send = started
            while time.monotonic() < deadline:
                now = time.monotonic()
                if now < send_deadline and now >= next_send and attempted < expected:
                    sequence = attempted
                    attempted += 1
                    payload = tag + struct.pack("!Q", sequence) + padding
                    stamp = time.monotonic_ns()
                    max_send_lag_ms = max(max_send_lag_ms, (now - next_send) * 1000)
                    try:
                        if connection.send(payload) == payload_size:
                            sent[sequence] = stamp
                        else:
                            send_errors += 1
                    except OSError:
                        send_errors += 1
                    next_send = started + attempted * interval
                wait = 0.01
                if time.monotonic() < send_deadline and attempted < expected:
                    wait = max(0, min(wait, next_send - time.monotonic()))
                wait = max(0, min(wait, deadline - time.monotonic()))
                for _key, _events in selector.select(wait):
                    # An echo peer can send indefinitely. Always return to the
                    # clock/send loop; draining until EAGAIN can starve both.
                    for _ in range(64):
                        if time.monotonic() >= deadline:
                            break
                        try:
                            payload = connection.recv(65536)
                        except BlockingIOError:
                            break
                        except OSError:
                            receive_errors += 1
                            break
                        stamp = time.monotonic_ns()
                        if len(payload) != payload_size or payload[:16] != tag:
                            invalid += 1
                            continue
                        sequence = struct.unpack("!Q", payload[16:24])[0]
                        if sequence not in sent or payload[24:] != padding:
                            invalid += 1
                            continue
                        is_duplicate = sequence in received
                        if include_trace:
                            if len(receive_trace) < MAX_TRACE_RECEIVES:
                                receive_trace.append(
                                    dict(
                                        sequence=sequence, received_ns=stamp, duplicate=is_duplicate
                                    )
                                )
                            else:
                                trace_truncated += 1
                        if is_duplicate:
                            duplicate += 1
                            continue
                        if sequence < greatest_sequence:
                            reordered += 1
                        greatest_sequence = max(greatest_sequence, sequence)
                        received[sequence] = stamp
            elapsed = time.monotonic() - started
    rtts = [(stamp - sent[key]) / 1_000_000 for key, stamp in received.items()]
    missing = len(sent) - len(received)
    late = sum(value > late_ms for value in rtts)
    shortfall = expected - attempted
    ok = len(sent) == expected and not (
        missing or late or duplicate or invalid or send_errors or receive_errors
    )
    result = dict(
        status="ok" if ok else "failed",
        protocol="udp-echo",
        run_id=tag.hex(),
        target=str(address),
        port=port,
        send_window_seconds=duration,
        drain_seconds=drain,
        elapsed_seconds=elapsed,
        intended=expected,
        attempted=attempted,
        sent=len(sent),
        received=len(received),
        schedule_shortfall=shortfall,
        missing=missing,
        duplicates=duplicate,
        invalid=invalid,
        reordered=reordered,
        late=late,
        late_threshold_ms=late_ms,
        send_errors=send_errors,
        receive_errors=receive_errors,
        payload_size=payload_size,
        byte_layer="UDP payload; excludes IP/UDP/VPN headers",
        sent_payload_bytes=len(sent) * payload_size,
        received_payload_bytes=len(received) * payload_size,
        sent_payload_bytes_per_send_window_second=len(sent) * payload_size / duration,
        loss_percent=100 * missing / len(sent) if sent else None,
        rtt_received_ms=_quantiles(rtts),
        max_send_lag_ms=max_send_lag_ms,
    )
    if include_trace:
        result["trace"] = dict(
            run_id=tag.hex(),
            sent=[dict(sequence=key, sent_ns=value) for key, value in sent.items()],
            received=receive_trace,
            truncated_receive_events=trace_truncated,
        )
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", help="Numeric echo-server IP; DNS is intentionally not used")
    parser.add_argument("port", type=int)
    parser.add_argument("--duration", type=float, default=6)
    parser.add_argument("--interval", type=float, default=0.02)
    parser.add_argument("--payload-size", type=int, default=128)
    parser.add_argument("--drain", type=float, default=1)
    parser.add_argument("--late-ms", type=float, default=150)
    parser.add_argument(
        "--trace-file", type=Path, help="New trace file; existing files are refused"
    )
    args = parser.parse_args(argv)
    options = dict(
        duration=args.duration,
        interval=args.interval,
        payload_size=args.payload_size,
        drain=args.drain,
        late_ms=args.late_ms,
    )
    try:
        _parameters(args.host, args.port, **options)
        with ExitStack() as stack:
            output = (
                stack.enter_context(args.trace_file.open("x", encoding="utf-8"))
                if args.trace_file
                else None
            )
            result = udp_probe(args.host, args.port, **options, include_trace=output is not None)
            if output is not None:
                json.dump(result.pop("trace"), output, allow_nan=False)
        print(json.dumps(result, allow_nan=False))
        return 0 if result["status"] == "ok" else 1
    except (OSError, ValueError) as error:
        print(
            json.dumps(
                dict(
                    status="error",
                    error_type=type(error).__name__,
                    detail=str(error)
                    if isinstance(error, ValueError)
                    else "Probe setup/output failed",
                    errno=getattr(error, "errno", None),
                )
            )
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
