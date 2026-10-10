"""Shared runtime home. Imports never create directories or migrate data."""

from aegis.config import load_configuration as _load_configuration
_load_configuration()
import json
import os
from pathlib import Path
import tempfile

from aegis.config import PROJECT_ROOT


def _absolute(value):
    path = Path(value).expanduser()
    return (path if path.is_absolute() else PROJECT_ROOT / path).resolve()


def runtime_paths(environ=None, platform=None):
    env = os.environ if environ is None else environ
    home = _absolute(env.get("AEGIS_HOME") or PROJECT_ROOT / "runtime")
    data = _absolute(env.get("AEGIS_DATA_DIR") or home / "data")
    paths = {
        "home": home,
        "data": data,
        "uploads": _absolute(env.get("UPLOAD_DIR") or home / "uploads"),
        "reports": _absolute(env.get("REPORT_DIR") or home / "reports"),
        "scans": _absolute(env.get("AEGIS_SCAN_DIR") or home / "artifacts"),
        "tmp": _absolute(env.get("AEGIS_TEMP_DIR") or home / "tmp"),
        "cache": _absolute(env.get("AEGIS_CACHE_DIR") or home / "cache"),
        "logs": _absolute(env.get("AEGIS_LOG_DIR") or home / "logs"),
    }
    paths["jadx_state"] = _absolute(env.get("AEGIS_JADX_STATE_DIR") or paths["cache"] / "jadx")
    for key in ("scans", "tmp", "jadx_state"):
        for durable in (data, paths["reports"], paths["uploads"], paths["logs"]):
            if paths[key] == durable or paths[key] in durable.parents or durable in paths[key].parents:
                raise ValueError(f"Unsafe runtime layout: {key} overlaps durable storage {durable}")
    return paths


def runtime_environment(environ=None):
    paths = runtime_paths(environ)
    mapping = {"AEGIS_HOME": "home", "AEGIS_DATA_DIR": "data", "UPLOAD_DIR": "uploads",
               "REPORT_DIR": "reports", "AEGIS_SCAN_DIR": "scans", "AEGIS_TEMP_DIR": "tmp",
               "AEGIS_CACHE_DIR": "cache", "AEGIS_LOG_DIR": "logs", "AEGIS_JADX_STATE_DIR": "jadx_state"}
    result = {key: str(paths[value]) for key, value in mapping.items()}
    result.update({key: str(paths["tmp"]) for key in ("TEMP", "TMP", "TMPDIR")})
    return result


def temporary_workspace():
    path = runtime_paths()["tmp"]
    path.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="scan-", dir=path)


if __name__ == "__main__":
    print(json.dumps(runtime_environment()))
