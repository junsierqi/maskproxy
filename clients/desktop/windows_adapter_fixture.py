"""Owned process/native pauses and disk-model fixtures; never a production worker."""

import json
import os
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from maskproxy_device import windows_adapter_worker as protocol  # noqa: E402

DRIVER = dict(
    inf="oem1.inf",
    version="9.27.0.0",
    provider="Explicit software driver fixture",
    inf_sha256="a" * 64,
    image_sha256="b" * 64,
)


def save(path, value):
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def checkpoint(root, request):
    save(root / "fixture-ready.json", dict(instance=request["instance"], worker_pid=os.getpid()))
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        time.sleep(0.05)
    raise RuntimeError("Owned fixture pause deadline expired")


def model_worker(mode, model):
    request = protocol.read_request()
    if request is None:
        return
    operation = request["operation"]
    if mode == "hang" and operation == "create":
        checkpoint(model.parent, request)
    if mode == "deny-remove" and operation == "remove":
        protocol.respond(request, code="adapter_native_failed")
        return
    current = json.loads(model.read_text()) if model.exists() else None
    data, code = None, ""
    if operation == "driver":
        data = DRIVER
    elif operation == "create":
        if current is not None:
            code = "adapter_identity_changed"
        else:
            data = dict(
                instance=request["instance"],
                guid="{" + str(uuid.uuid4()).upper() + "}",
                hardware=["tap0901"],
                service="tap0901",
            )
            save(model, data)
    elif operation == "query":
        data = current
    elif current is not None:
        if current["instance"] != request["instance"] or (
            request["guid"] is not None and current["guid"] != request["guid"]
        ):
            code = "adapter_identity_changed"
        else:
            model.unlink()
    if operation == "create" and mode == "wait-created":
        checkpoint(model.parent, request)
    if operation == "create" and mode == "reboot-create":
        protocol.respond(request, code="adapter_reboot_required")
        return
    if operation == "create" and mode in ("partial", "flood", "bad-nonce"):
        if mode == "bad-nonce":
            request["nonce"] = "0" * 32
            protocol.respond(request, data=data)
        else:
            path = Path(request["result_directory"]) / "result.json"
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(b"{" if mode == "partial" else b"x" * 16385)
        return
    protocol.respond(request, data=data, code=code)


def native_paused_worker(*, deny_remove=False):
    from maskproxy_device.errors import ClientError
    from maskproxy_device.windows_adapter_native import NativeAdapters

    request = protocol.read_request()
    if request is None:
        return
    root = Path(request["result_directory"]).parent
    if request["operation"] == "create":
        # Actual registration already happened when create invokes install.
        NativeAdapters.install = lambda *_args: checkpoint(root, request)
    if deny_remove and request["operation"] == "remove":

        def refuse(*_args):
            raise ClientError("adapter_native_failed", "Injected owned adapter removal refusal")

        NativeAdapters.remove = refuse
    try:
        data = protocol.execute(request, NativeAdapters())
    except Exception:
        protocol.respond(request, code="adapter_native_failed")
    else:
        protocol.respond(request, data=data)


def creator(root, identity, mode):
    from maskproxy_device.windows_adapter import WindowsAdapter

    def command(request):
        if mode.startswith("native"):
            if mode == "native-preinstall" and request["operation"] == "create":
                return [
                    sys._base_executable,
                    "-I",
                    str(Path(__file__).resolve()),
                    "--native-paused-worker",
                ]
            return [sys._base_executable, "-I", str(Path(protocol.__file__))]
        return [
            sys.executable,
            str(Path(__file__).resolve()),
            "--model-worker",
            "wait-created" if request["operation"] == "create" else "normal",
            str(root / "fixture-device.json"),
        ]

    resource = WindowsAdapter(root, identity, _worker_command=command)
    resource.create()
    # Full real creation completed, but owner death must not be mistaken for
    # adapter retirement. Keep exact journaled state for explicit recovery.
    record = resource.intent
    checkpoint(root, dict(instance=record.instance))


def main():
    if sys.argv[1:] == ["--native-paused-worker"]:
        native_paused_worker()
    elif sys.argv[1:] == ["--native-deny-remove"]:
        native_paused_worker(deny_remove=True)
    elif len(sys.argv) == 4 and sys.argv[1] == "--model-worker":
        model_worker(sys.argv[2], Path(sys.argv[3]))
    elif len(sys.argv) == 5 and sys.argv[1] == "--creator":
        creator(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    else:
        raise ValueError("Invalid owned adapter fixture")


if __name__ == "__main__":
    # -I workers explicitly restore only this checked-in package directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
