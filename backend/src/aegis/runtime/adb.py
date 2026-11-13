"""Read-only ADB discovery/preflight. Never installs APKs or mutates a device.

Safety properties: no shell interpolation, explicit device selection, short timeouts,
no device operations beyond read-only commands. Note: adb itself may start its host daemon. Subsequent runtime
execution must introduce its own policy-gated, per-device session manager.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any, Callable

_SERIAL = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")
_ALLOWED_PROP = frozenset({
    "sys.boot_completed", "ro.build.version.sdk", "ro.build.version.release",
    "ro.product.cpu.abi", "ro.product.model", "ro.kernel.qemu",
})


def _adb_binary() -> str | None:
    configured = os.environ.get("AEGIS_ADB_PATH", "").strip()
    if configured:
        # Operator-provided executable path, never a user-supplied command line.
        return configured if os.path.isfile(configured) else None
    return shutil.which("adb")


def _run(argv: list[str], timeout: float = 8.0,
         runner: Callable[..., Any] = subprocess.run) -> tuple[str, str, int]:
    try:
        completed = runner(argv, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, shell=False,
                           creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        return (completed.stdout or "", completed.stderr or "", completed.returncode)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return "", type(exc).__name__, -1


def discover_devices(*, runner: Callable[..., Any] = subprocess.run,
                     adb_binary: str | None = None) -> dict:
    """Read connected-device listing; no shell commands are executed on targets."""
    adb = adb_binary if adb_binary is not None else _adb_binary()
    if not adb:
        return {"available": False, "status": "adb_not_installed", "devices": []}
    stdout, stderr, status = _run([adb, "devices", "-l"], runner=runner)
    if status != 0:
        return {"available": True, "status": "adb_error", "devices": [],
                "detail": stderr[:200]}
    devices = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        fields = line.split()
        if len(fields) < 2 or not _SERIAL.fullmatch(fields[0]):
            continue
        serial, state = fields[:2]
        # Only expected states are surfaced. No invented 'ready' state.
        state = state if state in {"device", "offline", "unauthorized", "recovery", "sideload"} else "unknown"
        devices.append({"serial": serial, "state": state,
                        "transport": "emulator" if serial.startswith("emulator-") else "unknown"})
    return {"available": True, "status": "ok", "devices": devices}


def preflight_device(serial: str, *, runner: Callable[..., Any] = subprocess.run,
                     adb_binary: str | None = None) -> dict:
    """Read-only preflight; requires exact serial currently shown as 'device'."""
    if not isinstance(serial, str) or not _SERIAL.fullmatch(serial):
        raise ValueError("Invalid ADB device serial")
    current = discover_devices(runner=runner, adb_binary=adb_binary)
    if current["status"] != "ok":
        return {"status": current["status"], "ready": False}
    matches = [d for d in current["devices"] if d["serial"] == serial]
    if not matches:
        return {"status": "not_found", "ready": False}
    if matches[0]["state"] != "device":
        return {"status": matches[0]["state"], "ready": False}
    adb = adb_binary if adb_binary is not None else _adb_binary()
    properties = {}
    for key in ("sys.boot_completed", "ro.build.version.sdk", "ro.build.version.release", "ro.product.cpu.abi"):
        if key not in _ALLOWED_PROP:  # Explicit allow-list even in internal caller.
            continue
        out, _, ret = _run([adb, "-s", serial, "shell", "getprop", key], runner=runner)
        properties[key] = out.strip()[:100] if ret == 0 else None
    booted = properties.get("sys.boot_completed") == "1"
    return {"status": "ready" if booted else "boot_incomplete", "ready": booted,
            "properties": properties, "capabilities": {"adb_shell": booted,
            "privileged_filesystem": False, "drozer": "not_checked", "frida": "not_checked"}}
