"""Explicit physical desktop test server; private startup/commands enter stdin.

Server push and namespace transport are fixtures. Manager authorization, native
Agent/nft counters and owner withdrawal are the actual production paths.
"""

import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLIENT_DNS = b'push "dhcp-option DNS 198.18.0.2"\n'
WINDOWS_DNS_QUERIES = 64
WINDOWS_DNS_BYTES = 8192


def expected_usage(echoes, dns=None):
    if type(echoes) is not int or not 0 < echoes <= 200:
        raise ValueError("Invalid bounded echo expectation")
    up = down = echoes * 156
    if dns is not None:
        if (
            type(dns) is not dict
            or set(dns) != {"upload", "download", "queries"}
            or any(type(v) is not int for v in dns.values())
            or not 1 <= dns["queries"] <= WINDOWS_DNS_QUERIES
            or not dns["queries"] * 40 <= dns["upload"] <= dns["queries"] * 540
            or not dns["queries"] * 40 <= dns["download"] <= dns["queries"] * 540
            or dns["upload"] + dns["download"] > WINDOWS_DNS_BYTES
        ):
            raise ValueError("Owned DNS usage is missing or uncertain")
        up += dns["upload"]
        down += dns["download"]
    return up, down


def dns_packet_metadata(packet, expected):
    """Diagnostic scalars only; never retain raw DNS names or packet payloads."""
    if type(packet) is not bytes or not 12 <= len(packet) <= 512:
        return dict(valid_header=False)
    _identifier, flags, qd, an, ns, ar = struct.unpack("!6H", packet[:12])
    result = dict(bytes=len(packet), flags=flags, questions=qd, answers=an, authority=ns, extra=ar)
    labels, offset = [], 12
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if size == 0:
            break
        if size > 63 or offset + size > len(packet):
            return dict(result, valid_question=False)
        labels.append(packet[offset : offset + size])
        offset += size
    else:
        return dict(result, valid_question=False)
    if offset + 4 > len(packet):
        return dict(result, valid_question=False)
    kind, family = struct.unpack("!HH", packet[offset : offset + 4])
    return dict(
        result,
        valid_question=True,
        expected_name=b".".join(labels).lower() == expected.encode("ascii"),
        question_type=kind,
        question_class=family,
        question_end=offset + 4,
    )


def windows_dns_answer(packet, expected):
    """Fixed positive answer via existing parser; refuse other valid questions."""
    import desktop_resolved_sandbox as resolved

    metadata = dns_packet_metadata(packet, expected)
    if metadata.get("expected_name") and metadata.get("question_type") == 1:
        response = resolved.answer_packet(packet, expected)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4)
        needle = answer + socket.inet_aton("198.18.0.9")
        if response.count(needle) != 1:
            raise ValueError("Exact mature DNS answer missing")
        return response.replace(needle, answer + socket.inet_aton("203.0.113.77"), 1), True
    if (
        not metadata.get("valid_question")
        or metadata["flags"] & 0xF800
        or metadata["questions"] != 1
        or metadata["answers"]
        or metadata["authority"]
        or metadata["extra"] not in (0, 1)
        or metadata["question_class"] != 1
    ):
        raise ValueError("Malformed owned DNS query; no success fallback")
    # REFUSED, no answers or additional records. This is never a recursive resolver.
    question = packet[12 : metadata["question_end"]]
    flags = 0x8000 | (metadata["flags"] & 0x0100) | 5
    return packet[:2] + struct.pack("!5H", flags, 1, 0, 0, 0) + question, False


def windows_dns_target():
    """Bounded owned DNS target; ordinary background queries get REFUSED."""
    import desktop_routed_vpn_test as routed

    context = routed.read_context()
    if set(context) != {"name", "ready", "snapshot", "resolved_backend"}:
        raise ValueError("Exact Windows DNS diagnostic context required")
    if context["resolved_backend"] is not True:
        raise ValueError("Exact independent DNS diagnostic owner required")
    if not isinstance(context["name"], str) or not re.fullmatch(
        r"routed-[a-f0-9]{16}\.maskproxy\.test", context["name"]
    ):
        raise ValueError("Exact bounded DNS diagnostic name required")
    for field in ("ready", "snapshot"):
        path = Path(routed.absolute(context[field]))
        routed.sandbox.trusted(path.parent, directory=True)
        if path.exists() or path.with_suffix(".pending").exists():
            raise ValueError("Fresh owned DNS files required")
    if context["ready"] == context["snapshot"]:
        raise ValueError("Distinct owned DNS files required")
    output = Path(context["snapshot"]).with_name("windows-dns-packet-metadata.json")
    if output.exists() or output.with_suffix(".pending").exists():
        raise ValueError("Fresh owned DNS diagnostic output required")
    observations = []
    stopped = False

    def stop(*_args):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    totals = dict(upload=0, download=0, queries=0)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("198.18.0.2", 53))
            server.settimeout(0.1)
            private_json(Path(context["snapshot"]), totals)
            private_json(Path(context["ready"]), dict(ready=True))
            deadline = time.monotonic() + 180
            while not stopped and time.monotonic() < deadline:
                try:
                    packet, peer = server.recvfrom(513)
                except TimeoutError:
                    continue
                if totals["queries"] >= WINDOWS_DNS_QUERIES:
                    raise ValueError("Owned DNS query capacity exhausted")
                metadata = dns_packet_metadata(packet, context["name"])
                observations.append(metadata)
                private_json(output, dict(packets=observations))
                response, matched = windows_dns_answer(packet, context["name"])
                if (
                    totals["upload"] + totals["download"] + len(packet) + len(response) + 56
                    > WINDOWS_DNS_BYTES
                ):
                    raise ValueError("Owned DNS aggregate IP-byte budget exhausted")
                metadata["positive_answer"] = matched
                server.sendto(response, peer)
                totals["upload"] += len(packet) + 28
                totals["download"] += len(response) + 28
                totals["queries"] += 1
                private_json(Path(context["snapshot"]), totals)
                private_json(output, dict(packets=observations))
    except BaseException as error:
        try:
            private_json(
                output,
                dict(
                    packets=observations,
                    error_type=type(error).__name__,
                    errno=getattr(error, "errno", None),
                ),
            )
        except BaseException:
            error.add_note("Owned DNS diagnostic write also failed; original error retained.")
        raise


def dns_policy(enabled, state):
    if type(enabled) is not bool or type(state) is not dict:
        raise ValueError("Explicit private DNS phase required")
    for field in ("live_sessions", "reserved", "uncertain"):
        if type(state.get(field)) is not int or state[field] != 0:
            raise ValueError("Private DNS phase still has live or uncertain resources")
    if state.get("active_binding") != [] or state.get("certificate_revoked") is not False:
        raise ValueError("Private DNS phase lacks the owner withdrawal fence")
    return CLIENT_DNS if enabled else b""


def sync_ccd_directory(directory):
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def set_client_dns(directory, enabled, state):
    """Only owned fixture policy; no auth interception or client platform trust."""
    from maskproxy_device.private_storage import private_directory, private_file

    content = dns_policy(enabled, state)  # Fence before any filesystem effect.
    directory = private_directory(directory)
    if any(path.name != "DEFAULT" for path in directory.iterdir()):
        raise ValueError("Unknown private CCD content retained")
    path = directory / "DEFAULT"
    try:
        path.lstat()
    except FileNotFoundError:
        present = False
    else:
        private_file(path)
        with path.open("rb") as stream:
            if stream.read(len(CLIENT_DNS) + 1) != CLIENT_DNS:
                raise ValueError("Private CCD content drift retained")
        present = True
    if enabled and not present:
        temporary = directory / "DEFAULT.pending"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_ccd_directory(directory)
    elif not enabled and present:
        path.unlink()
        sync_ccd_directory(directory)
    return dict(enabled=enabled, sha256=hashlib.sha256(content).hexdigest() if content else None)


def route_key(row):
    return json.dumps(
        {name: value for name, value in row.items() if name != "expires"}, sort_keys=True
    )


def capture_host_routes(command):
    """Explicitly observe both families; ip route alone only reports IPv4."""
    result = []
    for family in ("-4", "-6"):
        raw = command(["ip", "-j", family, "route", "show", "table", "all"])
        if not isinstance(raw, str) or len(raw) > 1024 * 1024:
            raise ValueError("Host route observation exceeds bound")
        rows = json.loads(raw)
        if type(rows) is not list or len(rows) > 4096 or any(type(row) is not dict for row in rows):
            raise ValueError("Host route observation schema refused")
        result.extend(rows)
    return result


def refreshable_routes(routes, interfaces):
    """Identify OS-reported IPv6 RA/SLAAC lifetime observations, never policy."""
    routers = {
        row.get("dev")
        for row in routes
        if row.get("protocol") == "ra" and ":" in row.get("gateway", "")
    }
    result = set()
    for row in routes:
        if "expires" not in row:
            continue
        destination = row.get("dst", "")
        if destination == "default":
            if row.get("protocol") == "ra" and ":" in row.get("gateway", ""):
                result.add(route_key(row))
            continue
        network = ipaddress.ip_network(destination, strict=False)
        if network.version != 6:
            continue
        if row.get("protocol") == "ra":
            result.add(route_key(row))
        elif row.get("protocol") == "kernel" and row.get("dev") in routers:
            for interface in interfaces:
                if interface.get("ifname") != row["dev"]:
                    continue
                for item in interface.get("addr_info", []):
                    if (
                        item.get("family") == "inet6"
                        and item.get("dynamic") is True
                        and type(item.get("valid_life_time")) is int
                        and 0 < item["valid_life_time"] < 2**32
                        and ipaddress.ip_network(
                            (item["local"], item["prefixlen"]),
                            strict=False,
                        )
                        == network
                    ):
                        result.add(route_key(row))
    return result


def host_preserved(before, after):
    """Exact configured fields/multiplicities; observe OS RA lifetime refresh.

    Router advertisements refresh lifetimes of RA/SLAAC routes. These eligible
    timers are separately retained observations. Unknown timers still require
    bounded countdown. No gateway/interface/metric/prefix change is accepted.
    """
    elapsed = after["observed"] - before["observed"]
    if before["dns"] != after["dns"] or not math.isfinite(elapsed) or not 0 <= elapsed <= 1000:
        return False

    def group(rows):
        result = defaultdict(list)
        for row in rows:
            expiry = row.get("expires")
            if "expires" in row and (type(expiry) is not int or not 0 <= expiry < 2**32):
                raise ValueError("Unexpected route expiry representation")
            key = route_key(row)
            result[key].append(expiry)
        return result

    original, current = group(before["routes"]), group(after["routes"])
    observed_lifetimes = set(before.get("refreshable", [])) & set(after.get("refreshable", []))
    if set(original) != set(current):
        return False
    for key, old in original.items():
        new = current[key]
        if len(old) != len(new) or old.count(None) != new.count(None):
            return False
        if key in observed_lifetimes:
            continue
        previous = sorted(item for item in old if item is not None)
        remaining = sorted(item for item in new if item is not None)
        if any(
            not 0 <= first - last <= math.ceil(elapsed) + 2
            for first, last in zip(previous, remaining, strict=True)
        ):
            return False
    return True


def network_arguments(arguments, policy):
    """Exact opt-in test policy; never change authentication or allowances."""
    if policy not in ("split", "windows-full"):
        raise ValueError("Explicit supported physical network policy required")
    expected = [
        "redirect-gateway def1",
        "dhcp-option DNS 1.1.1.1",
        "redirect-gateway ipv6",
        "block-ipv6",
    ]
    result, actual = [], []
    index = 0
    while index < len(arguments):
        if arguments[index] == "--push":
            if index + 1 >= len(arguments):
                raise ValueError("Incomplete native fixture push")
            actual.append(arguments[index + 1])
            index += 2
        else:
            result.append(arguments[index])
            index += 1
    if actual != expected:
        raise ValueError("Native push policy drift; fixture must be reviewed")
    pushes = (
        ["route 198.18.0.2 255.255.255.255"]
        if policy == "split"
        else [item.replace("DNS 1.1.1.1", "DNS 198.18.0.2") for item in expected]
    )
    return [*result, *(item for push in pushes for item in ("--push", push))]


def split_arguments(arguments):
    return network_arguments(arguments, "split")


def split_agent(policy="split"):
    sys.path.insert(0, str(ROOT / "nodes/openvpn"))
    import agent

    class SplitAgent(agent.Agent):
        def arguments(self):
            from maskproxy_device.private_storage import private_directory

            arguments = network_arguments(super().arguments(), policy)
            if policy == "windows-full":
                return arguments
            directory = private_directory(self.path.parent / "physical-ccd")
            return [*arguments, "--client-config-dir", str(directory)]

    value = json.loads(sys.stdin.buffer.read(8193))
    if not isinstance(value, dict) or set(value) != {"configuration"}:
        raise ValueError("Invalid private Agent fixture context")
    signal.signal(signal.SIGTERM, agent.stop)
    signal.signal(signal.SIGINT, agent.stop)
    sys.path.insert(0, str(ROOT / "clients/desktop"))
    SplitAgent(value["configuration"]).run()


def private_json(path, value):
    temporary = path.with_suffix(".pending")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def main():
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("Explicit native Linux root fixture required")
    import desktop_physical_bridge as bridge

    value = bridge.decode_json(sys.stdin.buffer.readline(8193), limit=8192)
    if set(value) - {"network_policy"} != {"listen_host", "peers", "context_file", "duration"}:
        raise ValueError("Invalid private physical fixture context")
    policy = value.get("network_policy", "split")
    if policy not in ("split", "windows-full"):
        raise ValueError("Invalid explicit physical network policy")
    bridge.address(value["listen_host"])
    destination = Path(value["context_file"])
    bridge.private_directory(destination.parent)
    if not destination.is_absolute() or destination.exists():
        raise ValueError("Fresh private fixture context required")
    bridge.validate(
        dict(
            **{name: value[name] for name in ("listen_host", "peers", "duration")},
            namespace="mopsabcdef",
            namespace_identity=[1, 1],
            certificate_file=str(destination),
            private_key_file=str(destination),
            ready_file=str(destination),
        )
    )
    # Importing the established native harness creates an isolated private DB/PKI.
    os.environ["MASKPROXY_ALLOWED_HOSTS"] = "127.0.0.1,localhost," + value["listen_host"]
    import openvpn_test as native
    import test_profiles as profile_fixture
    from control.models import DeviceBinding
    from cryptography import x509
    from django.db import connections, transaction
    from django.db.models import Sum
    from test_desktop_physical_bridge import tls_files

    native.TEMP._finalizer.detach()  # Never discard resource evidence on abrupt exit.
    namespace_records = {}
    original_command = native.command
    ownership = destination.with_name("physical-owned-namespaces.json")
    pending_namespace = destination.with_name("physical-pending-namespace.json")

    def host_snapshot(label=None):
        routes = capture_host_routes(original_command)
        interfaces = json.loads(original_command(["ip", "-j", "-6", "address", "show"]))
        result = dict(
            routes=routes,
            dns=hashlib.sha256(Path("/etc/resolv.conf").read_bytes()).hexdigest(),
            observed=time.monotonic(),
            refreshable=sorted(refreshable_routes(routes, interfaces)),
        )
        if label is not None:
            private_json(
                destination.with_name("physical-host-" + label + ".json"),
                result,
            )
        return result

    host_before = host_snapshot("before")

    def observed(args, text=None):
        if args[:3] == ["ip", "netns", "add"]:
            private_json(pending_namespace, dict(namespace=args[3], phase="creating"))
        result = original_command(args, text=text)
        if args[:3] == ["ip", "netns", "add"]:
            name = args[3]
            info = (Path("/run/netns") / name).stat()
            namespace_records[name] = [info.st_dev, info.st_ino]
            private_json(ownership, namespace_records)
            pending_namespace.unlink()
        return result

    native.command = observed
    from maskproxy_device.key_process import parent_death
    from maskproxy_device.process_identity import process_identity
    from maskproxy_device.vpn_process import single_threaded

    process_records = []
    process_path = destination.with_name("physical-owned-processes.json")

    def record_process(process, executable):
        deadline = time.monotonic() + 2
        while True:
            identity = process_identity(process.pid)
            if identity["executable"] == str(Path(executable).resolve()):
                break
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("Owned fixture process executable was not confirmed")
            time.sleep(0.01)
        process_records.append(identity)
        private_json(process_path, process_records)

    class PhysicalFixture(native.OpenVpnTests):
        @classmethod
        def spawn(cls, namespace, args, label, private_input=None):
            if not single_threaded():
                raise RuntimeError("Owned native fixture spawn requires one OS thread")
            log_path = native.WORK / (label + "-" + secrets.token_hex(3) + ".log")
            descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            output = os.fdopen(descriptor, "w")
            cls.logs.append(output)
            parent = os.getpid()
            launch = ["ip", "netns", "exec", namespace, *args] if namespace else args
            process = subprocess.Popen(
                launch,
                stdin=subprocess.PIPE if private_input is not None else None,
                stdout=output,
                stderr=subprocess.STDOUT,
                env=os.environ.copy(),
                start_new_session=True,
                preexec_fn=lambda: parent_death(parent),
            )
            process.log_path = log_path
            cls.processes.append(process)
            # Exact live executable/birth metadata precedes private worker input.
            record_process(process, args[0])
            if private_input is not None:
                process.stdin.write(json.dumps(private_input).encode() + b"\n")
                process.stdin.close()
            return process

        @classmethod
        def start_agent(cls):
            config = json.loads(cls.config.read_text())
            config["reneg_seconds"] = 70
            cls.config.write_text(json.dumps(config))
            (cls.config.parent / "physical-ccd").mkdir(mode=0o700)
            return cls.spawn(
                cls.server,
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--windows-full-agent" if policy == "windows-full" else "--split-agent",
                ],
                "physical-split-agent",
                private_input=dict(configuration=str(cls.config)),
            )

        @classmethod
        def cleanup(cls):
            # Exact inode before any namespace removal; keep context on failure.
            first = None
            for process in reversed(cls.processes):
                try:
                    cls.stop_process(process)
                except BaseException as error:
                    if first is None:
                        first = error
            for name in reversed(cls.namespaces):
                path = Path("/run/netns") / name
                try:
                    if not path.exists():
                        continue
                    info = path.stat()
                    if namespace_records.get(name) != [info.st_dev, info.st_ino]:
                        raise RuntimeError("Owned namespace identity changed; no deletion")
                    original_command(["ip", "netns", "delete", name])
                except BaseException as error:
                    if first is None:
                        first = error
            for output in cls.logs:
                output.close()
            connections.close_all()
            if first is not None:
                raise first

    fixture = PhysicalFixture(methodName="runTest")
    initialized = False
    stopped = False

    def stop(*_args):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    primary_error = None
    try:
        PhysicalFixture.setUpClass()
        initialized = True
        fixture.setUp()
        fixture.owner_unbind(fixture.identities[fixture.serial]["binding_id"])
        fixture.wait_switch()
        dns_context = dns_child = None
        if policy == "windows-full":
            dns_context = dict(
                name="routed-" + secrets.token_hex(8) + ".maskproxy.test",
                ready=str(native.WORK / "windows-dns-ready.json"),
                snapshot=str(native.WORK / "windows-dns-counts.json"),
                # Existing EDNS-capable test wire parser, not a Windows backend.
                resolved_backend=True,
            )
            dns_child = PhysicalFixture.spawn(
                fixture.router,
                [sys.executable, str(Path(__file__).resolve()), "--windows-dns-target"],
                "windows-dns-target",
                private_input=dns_context,
            )
            deadline = time.monotonic() + 5
            while not Path(dns_context["ready"]).exists():
                if dns_child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Owned Windows DNS target readiness failed")
                time.sleep(0.02)
        ca, certificate, key = tls_files(native.WORK, value["listen_host"])
        ready = native.WORK / "physical-bridge-ready.json"
        bridge_context = dict(
            **{name: value[name] for name in ("listen_host", "peers", "duration")},
            namespace=fixture.server,
            namespace_identity=namespace_records[fixture.server],
            certificate_file=str(certificate),
            private_key_file=str(key),
            ready_file=str(ready),
        )
        relay = PhysicalFixture.spawn(
            None,
            [sys.executable, str(ROOT / "tests/desktop_physical_bridge.py")],
            "physical-host-bridge",
            private_input=bridge_context,
        )
        deadline = time.monotonic() + 10
        while not ready.exists():
            if relay.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("Owned physical bridge did not become ready")
            time.sleep(0.05)
        ports = bridge.decode_json(ready.read_bytes(), limit=8192)
        if set(ports) != {"udp_port", "tls_port"} or any(
            type(port) is not int or not 1 <= port <= 65535 for port in ports.values()
        ):
            raise RuntimeError("Invalid owned bridge port metadata")
        original = fixture.client_config.read_text()
        vpn_ca = x509.load_pem_x509_certificate(
            re.search(r"<ca>\s*(.*?)\s*</ca>", original, re.S).group(1).encode()
        )
        vpn_certificate = x509.load_pem_x509_certificate(
            re.search(r"<cert>\s*(.*?)\s*</cert>", original, re.S).group(1).encode()
        )
        exported = profile_fixture.browser_export(
            vpn_ca,
            vpn_certificate,
            fixture.profile_private_key(),
            host=value["listen_host"],
            port=ports["udp_port"],
        )
        profile = native.WORK / "physical-shared.ovpn"
        descriptor = os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(exported)
        private_json(
            destination,
            dict(
                profile=str(profile),
                portal_ca=str(ca),
                origin=f"https://{value['listen_host']}:{ports['tls_port']}",
                device_id=fixture.device.pk,
                serial=fixture.serial,
                work=str(native.WORK),
                namespace_records=namespace_records,
                client_namespace=fixture.client,
                client_namespace_identity=namespace_records[fixture.client],
                **(dict(network_policy=policy, dns=dns_context) if dns_context else {}),
            ),
        )

        def snapshot():
            with transaction.atomic():
                account = native.AccountEntitlement.objects.get(user=fixture.user)
                totals = native.UsageEvent.objects.filter(
                    user=fixture.user,
                    epoch=account.epoch,
                ).aggregate(
                    upload=Sum("upload_bytes"),
                    download=Sum("download_bytes"),
                    uncertain=Sum("unconfirmed_bytes"),
                )
                reserved = (
                    native.OpenVpnLease.objects.filter(
                        user=fixture.user,
                        epoch=account.epoch,
                        state="active",
                    ).aggregate(total=Sum("amount"))["total"]
                    or 0
                )
                if (account.upload_bytes, account.download_bytes, account.unconfirmed_bytes) != (
                    totals["upload"] or 0,
                    totals["download"] or 0,
                    totals["uncertain"] or 0,
                ) or account.reserved_bytes != reserved:
                    raise AssertionError("Independent physical ledger aggregates differ")
                if (
                    account.upload_bytes
                    + account.download_bytes
                    + account.unconfirmed_bytes
                    + reserved
                    > account.quota_bytes
                ):
                    raise AssertionError("Physical accounting exceeds quota")
                tickets = native.DeviceAuthTicket.objects.filter(
                    certificate_id=fixture.serial,
                    used_key_id__isnull=False,
                )
                return dict(
                    upload=account.upload_bytes,
                    download=account.download_bytes,
                    uncertain=account.unconfirmed_bytes,
                    reserved=reserved,
                    quota=account.quota_bytes,
                    used_kids=sorted(set(tickets.values_list("used_key_id", flat=True))),
                    used_cids=sorted(set(tickets.values_list("used_client_id", flat=True))),
                    used_binding_auth=sorted(
                        set(tickets.values_list("binding_id", "used_client_id", "used_key_id"))
                    ),
                    active_binding=list(
                        DeviceBinding.objects.filter(
                            device=fixture.device,
                            revoked_at__isnull=True,
                        ).values("id", "generation", "public_key_hash")
                    ),
                    live_sessions=native.OpenVpnSession.objects.filter(
                        certificate_id=fixture.serial,
                        disconnected_at__isnull=True,
                    ).count(),
                    certificate_revoked=native.OpenVpnCertificate.objects.get(
                        pk=fixture.serial
                    ).revoked_at
                    is not None,
                    **(dict(dns_target_alive=dns_child.poll() is None) if dns_child else {}),
                )

        print('{"physical_fixture_ready":true}', flush=True)
        deadline = time.monotonic() + value["duration"]
        while not stopped and time.monotonic() < deadline:
            if relay.poll() is not None or PhysicalFixture.agent.poll() is not None:
                raise RuntimeError("Owned physical data/control fixture stopped unexpectedly")
            readable, _, _ = select.select([sys.stdin], [], [], 0.2)
            if not readable:
                continue
            raw = sys.stdin.buffer.readline(8193)
            if not raw:
                break
            request = bridge.decode_json(raw, limit=8192)
            action = request.get("action")
            if action == "snapshot" and set(request) == {"action"}:
                result = snapshot()
            elif action == "client-dns" and set(request) == {"action", "enabled"}:
                if policy != "split":
                    raise ValueError("Full-network policy is immutable for this fixture")
                state = snapshot()
                result = set_client_dns(
                    fixture.config.parent / "physical-ccd", request["enabled"], state
                )
                private_json(
                    destination.with_name("physical-dns-policy.json"),
                    dict(result=result, fence=state),
                )
            elif action == "approve" and set(request) == {"action", "fingerprint"}:
                digest = request["fingerprint"]
                if not isinstance(digest, str) or re.fullmatch("[a-f0-9]{64}", digest) is None:
                    raise ValueError("Invalid explicit target fingerprint")
                fixture.device.refresh_from_db()
                state = native.device_registration.device_binding_state(fixture.device)
                result = json.loads(
                    fixture.run_in(
                        fixture.server,
                        [
                            sys.executable,
                            str(ROOT / "tests/openvpn_test.py"),
                            "--owner-device-action",
                        ],
                        text=json.dumps(
                            dict(
                                email=fixture.user.email,
                                password="isolated user password",
                                device_id=fixture.device.pk,
                                action="binding/approve",
                                approval=dict(
                                    serial=fixture.serial,
                                    generation=state["generation"],
                                    approval_revision=state["approval_revision"],
                                    public_key_hash=digest,
                                ),
                            )
                        ),
                    )
                )
            elif action == "unbind" and set(request) == {"action"}:
                binding = DeviceBinding.objects.get(device=fixture.device, revoked_at__isnull=True)
                fixture.owner_unbind(binding.pk)
                fixture.wait_switch()
                result = snapshot()
            elif action == "check" and set(request) == {"action", "echoes"}:
                echoes = request["echoes"]
                dns = None
                if dns_context is not None:
                    counts = Path(dns_context["snapshot"])
                    if counts.stat().st_size > 1024:
                        raise ValueError("Owned DNS counter file exceeds bound")
                    dns = bridge.decode_json(counts.read_bytes(), limit=1024)
                upload, download = expected_usage(echoes, dns)
                result = snapshot()
                settle_deadline = time.monotonic() + 6
                while time.monotonic() < settle_deadline and (
                    result["upload"] < upload or result["download"] < download or result["reserved"]
                ):
                    time.sleep(0.1)
                    result = snapshot()
                if (
                    result["upload"],
                    result["download"],
                    result["uncertain"],
                    result["reserved"],
                ) != (
                    upload,
                    download,
                    0,
                    0,
                ) or result["certificate_revoked"]:
                    raise AssertionError("Physical directional echo accounting/retirement differs")
                if dns is not None:
                    result["dns"] = dns
            elif action == "shutdown" and set(request) == {"action"}:
                result = snapshot()
                stopped = True
            else:
                raise ValueError("Unsupported private physical fixture command")
            print(json.dumps(dict(action=action, result=result), default=str), flush=True)
    except BaseException as error:
        primary_error = error
        raise
    finally:
        try:
            if initialized:
                PhysicalFixture.cleanup()
            else:
                PhysicalFixture.doClassCleanups()
                failures = getattr(PhysicalFixture, "tearDown_exceptions", [])
                if failures:
                    raise failures[0][1]
            remaining = [name for name in namespace_records if (Path("/run/netns") / name).exists()]
            living = [
                process.pid for process in PhysicalFixture.processes if process.poll() is None
            ]
            host_after = host_snapshot("after")
            private_json(
                destination.with_name("physical-cleanup.json"),
                dict(
                    remaining_namespaces=remaining,
                    living_owned_processes=living,
                    pending_namespace=pending_namespace.exists(),
                    host_snapshot_preserved=host_preserved(host_before, host_after),
                ),
            )
            if (
                remaining
                or living
                or pending_namespace.exists()
                or not host_preserved(host_before, host_after)
            ):
                raise RuntimeError("Owned physical fixture retirement remains uncertain")
        except BaseException:
            if primary_error is None:
                raise
            primary_error.add_note("Exact physical fixture cleanup/context remains pending.")
        finally:
            native.command = original_command


if __name__ == "__main__":
    if sys.argv[1:] == ["--split-agent"]:
        split_agent()
    elif sys.argv[1:] == ["--windows-full-agent"]:
        split_agent("windows-full")
    elif sys.argv[1:] == ["--windows-dns-target"]:
        windows_dns_target()
    elif not sys.argv[1:]:
        main()
    else:
        raise RuntimeError("Only explicit physical fixture entry points are supported")
