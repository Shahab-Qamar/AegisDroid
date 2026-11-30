"""Bounded read-only device observations; availability is not security assurance."""
from datetime import datetime, timezone
import os
import re
import subprocess
import time

from aegis.runtime.adb import _adb_binary; from aegis.runtime.adb import _run; from aegis.runtime.adb import preflight_device


def _number(text, pattern):
    match = re.search(pattern, text, re.MULTILINE | re.IGNORECASE)
    return int(match[1]) if match else None


def _battery(text):
    level = _number(text, r"^\s*level:\s*(\d+)\s*$")
    scale = _number(text, r"^\s*scale:\s*(\d+)\s*$")
    status = _number(text, r"^\s*status:\s*(\d+)\s*$")
    temperature = _number(text, r"^\s*temperature:\s*(-?\d+)\s*$")
    percent = round(level * 100 / scale, 1) if level is not None and scale and level <= scale else None
    return {"percent": percent, "charging": status in (2, 5) if status in (2, 3, 4, 5) else None,
            "temperature_c": temperature / 10 if temperature is not None else None}


def _memory(text):
    total = _number(text, r"^MemTotal:\s*(\d+)\s+kB")
    available = _number(text, r"^MemAvailable:\s*(\d+)\s+kB")
    return {"total_mb": round(total / 1024, 1) if total is not None else None,
            "available_mb": round(available / 1024, 1) if available is not None else None}


def _storage(text):
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 6 and (fields[-1] == "/data" or fields[-1].startswith("/data/")) and all(x.isdigit() for x in fields[1:4]):
            return {"total_mb": round(int(fields[1]) / 1024, 1), "available_mb": round(int(fields[3]) / 1024, 1)}
    return {"total_mb": None, "available_mb": None}


def _screen(text):
    wake = re.search(r"mWakefulness=(Awake|Asleep|Dozing|Dreaming)\b", text)
    lock = re.search(r"\b(?:mKeyguardShowing|mShowingLockscreen|isKeyguardShowing)=(true|false)\b", text)
    if not lock:
        lock = re.search(r"KeyguardServiceDelegate\s*[\r\n]+[ \t]+showing=(true|false)\b", text)
    return {"wakefulness": wake[1] if wake else None, "locked": lock[1] == "true" if lock else None}


def device_health(serial, *, runner=subprocess.run, adb_binary=None):
    deadline = time.monotonic() + 30

    def bounded_runner(argv, **kwargs):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(argv, 30)
        kwargs["timeout"] = min(kwargs.get("timeout", 5), 5, remaining)
        return runner(argv, **kwargs)

    preflight = preflight_device(serial, runner=bounded_runner, adb_binary=adb_binary)
    result = {"serial": serial, "observed_at": datetime.now(timezone.utc).isoformat(),
              "status": "BLOCKED", "preflight": preflight, "checks": {}, "warnings": [],
              "limitations": ["Read-only snapshot; readiness does not establish APK compatibility or vulnerability status.",
                              "No screenshot/log contents, installation, root escalation, Frida or Drozer session is attempted.",
                              "Command availability does not prove screenshot capture, log visibility or installation permission."]}
    if not preflight.get("ready"):
        result["reason"] = preflight.get("status", "unknown")
        return result
    adb = adb_binary if adb_binary is not None else _adb_binary()

    def read(name, args, parser, required):
        output, error, code = _run([adb, "-s", serial, "shell", *args], runner=bounded_runner)
        denied = bool(re.search(r"permission denied|permission denial|SecurityException", output + error, re.I))
        value = parser(output) if code == 0 and not denied else {}
        known = all(value.get(key) is not None for key in required)
        result["checks"][name] = {"status": "DENIED" if denied else "AVAILABLE" if known else "UNKNOWN",
                                   "value": value, "source": " ".join(args),
                                   "reason": "Permission denied" if denied else
                                   "Observed" if known else "Timeout or command unavailable" if code != 0 else "Reading unavailable or format unrecognized"}
        return value

    battery = read("battery", ["dumpsys", "battery"], _battery, ["percent", "charging"])
    storage = read("storage", ["df", "-k", "/data"], _storage, ["available_mb"])
    read("memory", ["cat", "/proc/meminfo"], _memory, ["total_mb", "available_mb"])
    read("thermal", ["dumpsys", "thermalservice"],
         lambda text: {"severity": _number(text, r"Thermal\s+Status:\s*([0-6])\b")}, ["severity"])
    screen = read("screen", ["dumpsys", "power"], lambda text: {"wakefulness": _screen(text)["wakefulness"]}, ["wakefulness"])
    lock = read("screen_lock", ["dumpsys", "window", "policy"], lambda text: {"locked": _screen(text)["locked"]}, ["locked"])
    identity = read("shell_identity", ["id"], lambda text: {"uid": _number(text, r"\buid=(\d+)\b")}, ["uid"])
    read("device_type", ["getprop", "ro.kernel.qemu"],
         lambda text: {"type": "emulator" if text.strip() == "1" or serial.startswith("emulator-") else
                       "not_identified_as_emulator" if text.strip() == "0" else None}, ["type"])
    read("package_manager", ["pm", "path", "android"],
         lambda text: {"query_available": True if re.search(r"^package:", text, re.M) else None}, ["query_available"])
    read("logcat_command", ["logcat", "--help"],
         lambda text: {"command_available": True if "logcat" in text.lower() else None}, ["command_available"])
    read("screenshot_command", ["which", "screencap"],
         lambda text: {"command_available": True if text.strip().endswith("/screencap") else None}, ["command_available"])
    result["capabilities"] = {"caller": "ROOT_SHELL" if identity.get("uid") == 0 else
                              "ADB_SHELL" if identity.get("uid") == 2000 else "UNKNOWN",
                              "root_shell_observed": identity["uid"] == 0 if identity.get("uid") is not None else None,
                              "root_escalation": "NOT_CHECKED", "drozer": "NOT_CHECKED", "frida": "NOT_CHECKED"}
    try:
        minimum_battery = float(os.environ.get("AEGIS_HEALTH_MIN_BATTERY_PERCENT", "20"))
        minimum_storage = float(os.environ.get("AEGIS_HEALTH_MIN_FREE_STORAGE_MB", "512"))
        if not 0 <= minimum_battery <= 100 or not 0 <= minimum_storage <= 1024 * 1024:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Invalid device-health warning thresholds") from exc
    result["warning_policy"] = {"min_battery_percent": minimum_battery, "min_free_storage_mb": minimum_storage,
                                "meaning": "Operational warnings, not calibrated compatibility requirements"}
    if battery.get("percent") is not None and battery["percent"] < minimum_battery:
        result["warnings"].append("Battery is below the configured warning threshold")
    if storage.get("available_mb") is not None and storage["available_mb"] < minimum_storage:
        result["warnings"].append("Free /data storage is below the configured warning threshold")
    thermal = result["checks"]["thermal"]["value"].get("severity")
    if thermal is not None and thermal >= 3:
        result["warnings"].append("Device reports severe or higher thermal throttling")
    if screen.get("wakefulness") in ("Asleep", "Dozing") or lock.get("locked") is True:
        result["warnings"].append("Screen is asleep or locked; interactive tests may need operator action")
    if any(check["status"] != "AVAILABLE" for check in result["checks"].values()):
        result["warnings"].append("Some health readings are unavailable; inspect UNKNOWN/DENIED checks")
    result["status"] = "WARNING" if result["warnings"] else "READY"
    return result
