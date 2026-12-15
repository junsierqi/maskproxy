"""Explicit owned active-core SIGKILL diagnostic, never healthy acceptance."""

import argparse
import hashlib
import json
import os
import re
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import desktop_parent_isolation as parent
import desktop_routed_vpn_test as routed
from maskproxy_device.process_identity import ProcessReference, valid_record


def reject():
    raise ValueError("Owned active-core diagnostic refused")


def validate_fault(intent, controller, runtime, isolated, outer, observed):
    if (
        intent is None
        or not valid_record(controller)
        or intent.controller != controller
        or not valid_record(intent.child)
        or intent.child["executable"] != str(Path(runtime).resolve(strict=True))
        or intent.child["pid"] == controller["pid"]
        or intent.child["boot"] != controller["boot"]
        or intent.child["owner"] != controller["owner"]
        or not isinstance(observed, dict)
        or observed.get("dns_expected") is not True
        or observed.get("namespaces") != isolated
    ):
        reject()
    parent.check_isolated(outer, isolated)


def process_namespaces(pid):
    return {
        name: [info.st_dev, info.st_ino]
        for name in ("mnt", "net")
        for info in [(Path("/proc") / str(pid) / "ns" / name).stat()]
    }


def kill_recorded(intent, controller, runtime, isolated, outer, observed, receipt):
    validate_fault(intent, controller, runtime, isolated, outer, observed)
    with (
        ProcessReference(controller["pid"]) as source,
        ProcessReference(intent.child["pid"]) as core,
    ):
        if (
            source.identity != controller
            or source.exited()
            or core.identity != intent.child
            or core.exited()
            or process_namespaces(controller["pid"]) != isolated
            or process_namespaces(intent.child["pid"]) != isolated
        ):
            reject()
        routed.private_json(
            receipt,
            dict(
                controller=controller,
                core=intent.child,
                namespaces=isolated,
                before=observed,
                fault="exact-owned-core-sigkill",
            ),
        )
        core.terminate(intent.child)  # Exact pidfd identity, never os.kill(pid).
        if not core.exited():
            reject()


def expected_native_failure(result):
    if result.testsRun != 1 or result.errors or len(result.failures) != 1:
        reject()
    text = result.failures[0][1]
    if "self.assertEqual(client.returncode, 130)" not in text or not text.rstrip().endswith(
        "AssertionError: 1 != 130"
    ):
        reject()


def validate_recovery(value):
    if not isinstance(value, dict) or set(value) != {
        "fds",
        "expected",
        "parent",
        "action",
        "state",
        "identity",
        "directory",
    }:
        reject()
    if (
        not isinstance(value["action"], str)
        or value["action"] not in {"recover", "restore-owned"}
        or not isinstance(value["identity"], str)
        or not re.fullmatch("[a-f0-9]{64}", value["identity"])
    ):
        reject()
    for field in ("state", "directory"):
        routed.absolute(value[field])
    directory = Path(value["directory"])
    if (
        directory.name != "routed-private-view"
        or not re.fullmatch("maskproxy-openvpn-[a-z0-9_]{8}", directory.parent.name)
        or Path(value["state"]) != directory.parent / "routed-state"
    ):
        reject()
    for field in ("expected", "parent"):
        if not isinstance(value[field], dict) or set(value[field]) != {"mnt", "net"}:
            reject()
        for item in value[field].values():
            routed.identity(item)
    parent.check_isolated(value["parent"], value["expected"])
    fds = value["fds"]
    if (
        not isinstance(fds, list)
        or len(fds) != 2
        or any(type(n) is not int or not 3 <= n < 2**20 for n in fds)
        or len(set(fds)) != 2
    ):
        reject()
    return value


def require_wrong_context_refusal(code, before, after, pending):
    if (
        code
        not in {
            "network_state_changed",
            "unsupported_network_backend",
            "session_process_context_changed",
        }
        or before is None
        or after != before
        or pending is not True
    ):
        reject()


def require_baseline_context(baseline, actual, expected, pid_scope):
    """FDs pin mount/net; the new payload additionally pins PID interpretation."""
    if (
        baseline["v"] != 2
        or baseline["namespaces"] != actual["namespaces"]
        or baseline["namespaces"]["pid"] != pid_scope
        or {k: baseline["namespaces"][k] for k in ("mnt", "net")} != expected
    ):
        reject()


def recovery_worker(value, *, enter_namespace=True):
    if type(enter_namespace) is not bool:
        reject()
    value = validate_recovery(value)
    if (
        sys.platform != "linux"
        or os.geteuid() != 0
        or routed.sandbox.identities() != value["parent"]
    ):
        reject()
    directory = routed.sandbox.trusted(value["directory"], directory=True)
    if json.loads((directory / "isolation.json").read_bytes()) != value["expected"]:
        reject()
    for descriptor, name in zip(value["fds"], ("mnt", "net"), strict=True):
        info = os.fstat(descriptor)
        if [info.st_dev, info.st_ino] != value["expected"][name]:
            reject()
    if not enter_namespace:
        if value["action"] != "recover":
            reject()
        from maskproxy_device.controller import Controller
        from maskproxy_device.errors import ClientError

        controller = Controller(value["state"])
        before = controller.journal.load(value["identity"])
        try:
            controller.recover(value["identity"])
        except ClientError as error:
            require_wrong_context_refusal(
                error.code,
                before,
                controller.journal.load(value["identity"]),
                controller.status(value["identity"])["recovery_required"],
            )
            return dict(error=error.code, wrong_context_refused=True, recovery_required=True)
        reject()
    for descriptor, flag in zip(value["fds"], (0x00020000, 0x40000000), strict=True):
        routed.setns(descriptor, flag)
    if routed.sandbox.identities() != value["expected"]:
        reject()
    from maskproxy_device import network_state
    from maskproxy_device.controller import Controller
    from maskproxy_device.errors import ClientError

    controller = Controller(value["state"])
    if value["action"] == "recover":
        try:
            result = controller.recover(value["identity"])
            return dict(recovery_required=result["recovery_required"])
        except ClientError as error:
            if (
                error.code not in {"network_state_changed", "session_dns_retirement_uncertain"}
                or getattr(error, "cleanup_owner", None) is not None
            ):
                raise
            return dict(
                error=error.code,
                recovery_required=controller.status(value["identity"])["recovery_required"],
            )
    intent = controller.journal.load(value["identity"])
    if intent is None or intent.network_guard is None or not intent.network_guard["armed"]:
        reject()
    from maskproxy_device.session_journal import pid_namespace

    if intent.version != 4 or intent.pid_namespace != pid_namespace():
        reject()
    for record in (intent.controller, intent.child):
        with ProcessReference(record["pid"]) as reference:
            if reference.identity == record and not reference.exited():
                reject()
    baseline = network_state.validate(intent.network_guard["baseline"])
    actual = network_state.capture()
    require_baseline_context(baseline, actual, value["expected"], intent.pid_namespace)
    extra = network_state.canonical(dict(dev="eth0", dst="192.0.2.1", flags=[]))
    if (
        extra in baseline["routes4"]
        or actual["routes4"] != sorted([*baseline["routes4"], extra])
        or actual["routes6"] != baseline["routes6"]
        or any(actual["dns"][k] != baseline["dns"][k] for k in ("mode", "gid"))
        or baseline["dns"]["sha256"] != hashlib.sha256(routed.sandbox.BASELINE).hexdigest()
    ):
        reject()
    path = Path("/etc/resolv.conf")
    backing = directory / "etc/resolv.conf"
    info, stored = path.lstat(), backing.lstat()
    if (info.st_dev, info.st_ino) != (stored.st_dev, stored.st_ino):
        reject()
    fault = json.loads((directory.parent / "crash-intent.json").read_bytes())
    devices = {
        row["dev"] for row in fault["before"]["routes"] if row.get("dev", "").startswith("tun")
    }
    if len(devices) != 1:
        reject()
    device = devices.pop()
    if not re.fullmatch("tun[0-9]{1,4}", device):
        reject()
    marker = "\n".join(
        (
            f"### openvpn {device} begin ###",
            "nameserver 198.18.0.2",
            f"### openvpn {device} end ###",
            "",
        )
    ).encode()
    if path.read_bytes() != marker + routed.sandbox.BASELINE:
        reject()
    routed.private_json(
        directory.parent / "network-restore-intent.json",
        dict(
            fixture_only=True,
            namespace=value["expected"],
            extra_route=json.loads(extra),
            dns_before=actual["dns"],
        ),
    )
    from maskproxy_device.key_process import run_bounded

    run_bounded(
        [network_state.trusted_ip(), "-4", "route", "del", "192.0.2.1/32", "dev", "eth0"],
        b"",
        timeout=3,
        death_guard=True,
    )
    descriptor = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        current = os.fstat(descriptor)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            reject()
        os.ftruncate(descriptor, 0)
        with os.fdopen(os.dup(descriptor), "wb") as output:
            output.write(routed.sandbox.BASELINE)
            output.flush()
            os.fsync(output.fileno())
    finally:
        os.close(descriptor)
    network_state.verify(baseline)
    return dict(
        fixture_only_restored=True,
        recovery_required=controller.status(value["identity"])["recovery_required"],
    )


def recovery_call(pins, isolated, context, action, *, enter_namespace=True):
    from maskproxy_device.key_process import run_bounded

    value = dict(
        fds=pins,
        expected=isolated,
        parent=routed.sandbox.identities(),
        action=action,
        state=context["state"],
        identity=context["identity"],
        directory=context["directory"],
    )
    validate_recovery(value)
    arguments = [sys.executable, str(Path(__file__).resolve()), "--recovery-worker"]
    if "installed_root" in context and action == "recover":
        arguments = parent.installed_client.client_arguments(
            context["installed_root"], recovery=True
        )
        value = dict(
            installed_root=context["installed_root"],
            recovery=value,
            enter_namespace=enter_namespace,
        )
    elif enter_namespace is not True:
        reject()  # Outside-context mode is explicit installed proof only.
    raw = run_bounded(
        arguments,
        json.dumps(value).encode(),
        pass_fds=tuple(pins),
        timeout=20,
        death_guard=True,
    )
    return json.loads(raw)


class Injection:
    def __init__(self, *, recover=False, installed_root=None):
        self.source, self.context, self.injected = None, None, False
        self.recover = recover
        self.installed_root = installed_root
        self.arguments = (
            parent.installed_client.client_arguments(installed_root)
            if installed_root is not None
            else None
        )

    def observe_start(self, process, value):
        arguments = value["arguments"]
        selected = (
            arguments == self.arguments
            if self.arguments is not None
            else (
                len(arguments) == 3
                and arguments[1:]
                == [
                    str(routed.Path(routed.__file__).resolve()),
                    "--isolated-client",
                ]
            )
        )
        if selected:
            if self.source is not None or not isinstance(value["private_input"], dict):
                reject()
            if self.installed_root is not None and (
                value["private_input"].get("installed_root") != self.installed_root
            ):
                reject()
            self.source, self.context = process, value["private_input"].copy()
        elif self.installed_root is not None and arguments[-1:] == ["--isolated-client"]:
            reject()

    def terminate(self, process, original):
        if process is not self.source:
            return original(process)
        if self.injected:
            reject()
        context = self.context
        from maskproxy_device.controller import Controller

        controller = Controller(context["state"])
        intent = controller.journal.load(context["identity"])
        directory = Path(context["directory"])
        isolated = json.loads((directory / "isolation.json").read_bytes())
        pins = routed.pin_namespaces(process, isolated)
        try:
            before = routed.probe_fds(
                pins, isolated, "snapshot", "routed-0000000000000000.maskproxy.test"
            )
            # Injection is only the original post-sequence source stop, never
            # cleanup of a not-yet-connected source process.
            logs = list(directory.parent.glob("routed-sequence-*.log"))
            if len(logs) != 1:
                reject()
            sequence = json.loads(logs[0].read_bytes())
            if (
                sequence["status"] != "ok"
                or sequence["sent"] != 38
                or sequence["received"] != 38
                or sequence["late"] != 0
            ):
                reject()
            if controller.journal.load(context["identity"]) != intent:
                reject()
            kill_recorded(
                intent,
                process.record,
                context["runtime"],
                isolated,
                context["parent"],
                before,
                directory.parent / "crash-intent.json",
            )
            self.injected = True
            process.wait(timeout=20)
            if process.returncode != 1:
                reject()
            after = routed.probe_fds(
                pins, isolated, "snapshot", "routed-0000000000000000.maskproxy.test"
            )
            status = controller.status(context["identity"])
            baseline = json.loads((directory / "before.json").read_bytes())
            recovery = {}
            if self.recover:
                if not status["recovery_required"]:
                    reject()
                from maskproxy_device.errors import ClientError

                pending_before = controller.journal.load(context["identity"])
                if self.installed_root is not None:
                    wrong = recovery_call(pins, isolated, context, "recover", enter_namespace=False)
                    if wrong != dict(
                        error=wrong.get("error"), wrong_context_refused=True, recovery_required=True
                    ):
                        reject()
                    require_wrong_context_refusal(
                        wrong["error"],
                        pending_before,
                        controller.journal.load(context["identity"]),
                        controller.status(context["identity"])["recovery_required"],
                    )
                    wrong_context_error = wrong["error"]
                else:
                    try:
                        controller.recover(context["identity"])
                    except ClientError as error:
                        require_wrong_context_refusal(
                            error.code,
                            pending_before,
                            controller.journal.load(context["identity"]),
                            controller.status(context["identity"])["recovery_required"],
                        )
                        wrong_context_error = error.code
                    else:
                        reject()
                dirty = recovery_call(pins, isolated, context, "recover")
                if context.get("resolved_backend", False):
                    if dirty != dict(
                        error="session_dns_retirement_uncertain", recovery_required=True
                    ):
                        reject()
                    recovery = dict(
                        wrong_context_refused=True,
                        wrong_context_error=wrong_context_error,
                        dirty_recovery_refused=True,
                        service_uncertain_pending=True,
                        fixture_only_restored=False,
                        explicit_recovery_cleared=False,
                    )
                else:
                    if dirty != dict(error="network_state_changed", recovery_required=True):
                        reject()
                    restored = recovery_call(pins, isolated, context, "restore-owned")
                    if restored != dict(fixture_only_restored=True, recovery_required=True):
                        reject()
                    recovered = recovery_call(pins, isolated, context, "recover")
                    if recovered != dict(recovery_required=False):
                        reject()
                    recovery = dict(
                        wrong_context_refused=True,
                        wrong_context_error=wrong_context_error,
                        dirty_recovery_refused=True,
                        fixture_only_restored=True,
                        explicit_recovery_cleared=True,
                    )
            routed.private_json(
                directory.parent / "crash-observed.json",
                dict(
                    injected=True,
                    source_exit=process.returncode,
                    sequence=sequence,
                    before=before,
                    after=after,
                    routes_restored=after["routes"] == baseline["routes"],
                    resolver_restored=(
                        after["resolved"]["configured"] == baseline["resolved"]["configured"]
                        if context.get("resolved_backend", False)
                        else after["dns_sha256"] == baseline["dns_sha256"]
                    ),
                    recovery_required=status["recovery_required"],
                    core_closed_observed=True,
                    **recovery,
                ),
            )
        finally:
            for descriptor in pins:
                os.close(descriptor)


def run(options):
    if sys.platform != "linux" or os.geteuid() != 0:
        reject()
    suite = routed.native_suite(options)
    injection = Injection(
        recover=options.expect_network_pending,
        installed_root=getattr(options, "installed_root", None),
    )
    start, terminate = routed.FixtureProcess.start, routed.FixtureProcess.terminate

    def observed_start(process, value, record):
        result = start(process, value, record)
        injection.observe_start(process, value)
        return result

    def injected_stop(process):
        return injection.terminate(process, terminate)

    with (
        patch.object(routed.FixtureProcess, "start", observed_start),
        patch.object(routed.FixtureProcess, "terminate", injected_stop),
    ):
        outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    expected_native_failure(outcome)
    if not injection.injected:
        reject()
    context = injection.context
    work = Path(context["directory"]).parent
    observed = json.loads((work / "crash-observed.json").read_bytes())
    if options.expect_network_pending:
        if not observed["recovery_required"] or not (
            observed.get("service_uncertain_pending")
            if options.resolved_backend
            else observed.get("explicit_recovery_cleared")
        ):
            reject()
    elif observed["recovery_required"]:
        # A pending real journal is never deleted to make this diagnostic pass.
        reject()
    import sqlite3

    deadline = time.monotonic() + 6
    while True:
        with sqlite3.connect((work / "control.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
            accounts = db.execute(
                "select upload_bytes,download_bytes,unconfirmed_bytes,reserved_bytes,quota_bytes "
                "from control_accountentitlement"
            ).fetchall()
            active = db.execute(
                "select count(*),coalesce(sum(amount),0) "
                "from control_openvpnlease where state='active'"
            ).fetchone()
        if active == (0, 0) or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    if options.resolved_backend:
        totals = json.loads((work / "routed-dns-counts.json").read_bytes())
        expected_accounts = [
            (
                observed["sequence"]["received"] * 156 + totals["upload"],
                observed["sequence"]["received"] * 156 + totals["download"],
                0,
                0,
                65536,
            )
        ]
    else:
        expected_accounts = [(6012, 6028, 0, 0, 65536)]
    if accounts != expected_accounts or active != (0, 0):
        reject()
    from maskproxy_device.keys import ProviderClient

    ProviderClient(Path(context["state"]) / "keys").open(
        "maskproxy-device-v1-" + context["identity"]
    ).delete()  # Only the exact new fixture key, after original owned cleanup.
    observed.update(
        full_installed_linux=getattr(options, "installed_root", None) is not None,
        diagnostic_only=True,
        original_native_failed=True,
        expected_assertion="source exit1 != normal130",
        account=accounts[0],
        active_leases=0,
        owned_key_deleted=True,
        defect_confirmed=not observed["recovery_required"]
        and (not observed["routes_restored"] or not observed["resolver_restored"]),
        regression_prevented=options.expect_network_pending
        and observed["recovery_required"]
        and (
            observed.get("service_uncertain_pending", False)
            if options.resolved_backend
            else observed.get("explicit_recovery_cleared", False)
        ),
    )
    routed.private_json(work / "crash-diagnostic-result.json", observed)
    print(
        json.dumps(
            {
                k: observed[k]
                for k in (
                    "diagnostic_only",
                    "original_native_failed",
                    "routes_restored",
                    "resolver_restored",
                    "recovery_required",
                    "defect_confirmed",
                    "account",
                    "active_leases",
                    "owned_key_deleted",
                    "regression_prevented",
                )
            }
        ),
        flush=True,
    )


def main():
    if sys.argv[1:] == ["--recovery-worker"]:
        print(json.dumps(recovery_worker(routed.read_context())), flush=True)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--dns-helper", required=True)
    parser.add_argument("--helper-sha256", required=True)
    parser.add_argument("--expect-network-pending", action="store_true")
    parser.add_argument("--resolved-backend", action="store_true")
    parser.add_argument("--installed-root")
    options = parser.parse_args()
    options.dns_write_denied = options.expect_dns_rejection = False
    run(options)


if __name__ == "__main__":
    main()
