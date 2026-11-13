"""One bounded ADB-shell Activity probe, separate from static findings and scores."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import uuid
import zipfile

from aegis.artifacts.paths import runtime_paths
from aegis.artifacts.storage import ensure_scan_root
from aegis.runtime.adb import _adb_binary; from aegis.runtime.adb import _run; from aegis.runtime.adb import _SERIAL; from aegis.runtime.adb import preflight_device
from aegis.runtime.planner import activity_test_plan


class DeviceBusy(Exception):
    pass


def _now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def device_lease(serial):
    """OS lock releases on process exit; no stale lease expiry or stealing."""
    folder = runtime_paths()["cache"] / "device-locks"
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / hashlib.sha256(serial.encode()).hexdigest()).open("a+b") as lock:
        lock.seek(0, 2)
        if lock.tell() == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise DeviceBusy("Device already has an Aegis runtime session") from exc
        try:
            yield
        finally:
            lock.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_UN)


def validate_input(results, apk_path, test_id):
    if not isinstance(results.get("scan_id"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", results["scan_id"]):
        raise ValueError("Invalid saved scan identity")
    identity = results.get("app_info") or {}
    with Path(apk_path).open("rb") as apk:
        digest = hashlib.file_digest(apk, "sha256").hexdigest()
    if not identity.get("sha256") or digest != identity["sha256"].lower():
        raise ValueError("Supply the exact APK from this static scan (SHA-256 mismatch or missing identity)")
    if results.get("platform") != "android":
        raise ValueError("Only Android APK scans support this probe")
    package = identity.get("package", "")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", package):
        raise ValueError("Static scan has no valid Android package identity")
    plan = activity_test_plan(results)
    test = next((t for t in plan["tests"] if t["test_id"] == test_id), None)
    if test is None or not re.fullmatch(r"[A-Za-z_.][A-Za-z0-9_.$]*", test["component"]):
        raise ValueError("Select an exported Activity from this scan's plan")
    try:
        minimum = int(identity.get("min_sdk"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Static min SDK is unavailable; compatibility cannot be established") from exc
    if minimum < 1:
        raise ValueError("Static min SDK is unavailable; compatibility cannot be established")
    with zipfile.ZipFile(apk_path) as archive:
        abis = sorted({p.split("/")[1] for p in archive.namelist()
                       if p.startswith("lib/") and p.endswith(".so") and len(p.split("/")) == 3})
    return package, test, digest, minimum, abis


def execute_activity(results, apk_path, serial, test_id, actor, *, runner=subprocess.run, adb_binary=None):
    if not isinstance(serial, str) or not _SERIAL.fullmatch(serial):
        raise ValueError("Invalid ADB device serial")
    package, test, digest, minimum, abis = validate_input(results, apk_path, test_id)
    adb = adb_binary or _adb_binary()
    if not adb:
        raise ValueError("ADB is unavailable; configure AEGIS_ADB_PATH")
    with device_lease(serial):
        record = {"schema_version": 1, "run_id": str(uuid.uuid4()), "scan_id": results["scan_id"],
                  "apk_sha256": digest, "package": package, "serial": serial, "actor": actor,
                  "caller": "ADB_SHELL", "test": dict(test), "started_at": _now(),
                  "execution": "BLOCKED", "security_verdict": "NOT_ASSESSED", "commands": [],
                  "compatibility": {"status": "UNKNOWN", "min_sdk": minimum, "apk_abis": abis},
                  "cleanup": "NOT_NEEDED", "limitations": [
                      "Activity launch is not vulnerability confirmation or normal-app access proof.",
                      "No extras, deep-link mutation, log collection, fuzzing or rule-specific verification.",
                      "Runtime requirements beyond SDK/ABI are decided by the package installer."]}
        destination = ensure_scan_root(results["scan_id"]) / "dynamic" / (record["run_id"] + ".json")
        destination.parent.mkdir(parents=True, exist_ok=True)

        def save():
            temporary = destination.with_suffix(".tmp")
            temporary.write_text(json.dumps(record, indent=2), encoding="utf-8")
            temporary.replace(destination)

        installed = False

        def command(name, args, timeout=8, shell=False, persist=True):
            nonlocal installed
            argv = [adb, "-s", serial]
            argv += ["shell", *(shlex.quote(a) for a in args)] if shell else args
            start = _now()
            stdout, stderr, code = _run(argv, timeout=timeout, runner=runner)
            if name == "install" and code == 0 and re.search(r"(?m)^Success\s*$", stdout):
                installed = True
            record["commands"].append({"name": name, "started_at": start, "ended_at": _now(),
                                       "arguments": args if name != "install" else ["install", "<verified-apk>"],
                                       "exit_code": code, "stdout": stdout[:8192], "stderr": stderr[:8192],
                                       "output_truncated": len(stdout) > 8192 or len(stderr) > 8192})
            if persist:
                save()
            return stdout, stderr, code

        try:
            record["preflight"] = preflight_device(serial, runner=runner, adb_binary=adb)
            if not record["preflight"].get("ready"):
                record["reason"] = "Device preflight is not ready"
                return record
            props = record["preflight"]["properties"]
            try:
                sdk = int(props.get("ro.build.version.sdk"))
            except (TypeError, ValueError):
                record["reason"] = "Device SDK is unknown"
                return record
            if sdk < minimum:
                record["compatibility"]["status"] = "INCOMPATIBLE"
                record["reason"] = "APK min SDK exceeds device SDK"
                return record
            record["compatibility"].update(status="PARTIAL", device_sdk=sdk)
            if abis:
                output, _, code = command("abi", ["getprop", "ro.product.cpu.abilist"], shell=True)
                supported = output.strip().split(",") if code == 0 and output.strip() else [props.get("ro.product.cpu.abi")]
                if not set(abis).intersection(supported):
                    record["compatibility"]["status"] = "INCOMPATIBLE"
                    record["reason"] = "APK native ABI does not match recorded device ABIs"
                    return record
            output, error, code = command("existing_package", ["pm", "path", package], shell=True)
            if code == 1 and not output.strip() and not error.strip():
                # Some Android versions return 1 for an absent package; confirm independently.
                listing, error, code = command("package_inventory", ["pm", "list", "packages", "--user", "current", package], shell=True)
                output = "installed" if f"package:{package}" in listing.splitlines() else ""
            if code != 0 or error.strip():
                record["reason"] = "Could not establish whether the target package is already installed"
                return record
            if output.strip():
                record["reason"] = "Package already installed; this probe never replaces or removes an existing app"
                return record
            record["execution"] = "RUNNING"
            save()
            output, error, code = command("install", ["install", str(Path(apk_path).resolve())], timeout=60)
            if code != 0 or not re.search(r"(?m)^Success\s*$", output):
                record["execution"] = "ERROR"
                record["reason"] = "Installation did not report success"
                if code == -1:
                    record["cleanup"] = "MANUAL_CHECK_REQUIRED"
                return record
            installed = True
            component = package + "/" + test["component"]
            output, error, code = command("activity_launch", ["am", "start", "-W", "-n", component], timeout=20, shell=True)
            launched = code == 0 and "Status: ok" in output and not re.search(r"Error|Exception|Permission Denial", output + error, re.I)
            record["execution"] = "EXECUTED" if launched else "ERROR" if code == -1 else "BLOCKED"
            record["test"]["execution"] = record["execution"]
            record["observation"] = "Launch reported success" if launched else "Launch failed, timed out or was denied"
            command("process", ["pidof", package], shell=True)
            return record
        finally:
            if installed:
                command("force_stop", ["am", "force-stop", package], shell=True, persist=False)
                output, _, code = command("uninstall", ["uninstall", package], timeout=20, persist=False)
                record["cleanup"] = "COMPLETED" if code == 0 and "Success" in output else "MANUAL_CHECK_REQUIRED"
            record["ended_at"] = _now()
            if record["execution"] == "RUNNING":
                record["execution"] = "ERROR"
            record["test"]["execution"] = record["execution"]
            save()
