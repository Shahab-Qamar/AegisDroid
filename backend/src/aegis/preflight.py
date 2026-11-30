"""Run with backend/.venv Python: preflight.py [--require-tools]. No scans."""
import argparse
import json
import os
import subprocess
import sys
import tempfile

from aegis.artifacts.paths import runtime_paths
from aegis.intake.tools import resolve_tool
from aegis.static.code.sast.semgrep_adapter import resolve_semgrep


def diagnose():
    from aegis.intake.decompiler import _jadx_subprocess_env
    tools = {name: resolve_tool(name).probe(env=_jadx_subprocess_env() if name == "jadx" else None)
             for name in ("java", "jadx", "apktool")}
    try:
        import androguard
        from androguard.misc import AnalyzeAPK
        tools["androguard"] = {"available": callable(AnalyzeAPK), "version": androguard.__version__, "error": ""}
    except Exception as exc:
        tools["androguard"] = {"available": False, "error": str(exc)}
    # Optional: an installed Python package alone does not prove its engine works.
    try:
        executable = resolve_semgrep()
        if not executable:
            raise FileNotFoundError("Semgrep is not installed in the backend environment or PATH")
        env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
        env["PATH"] = os.path.dirname(executable) + os.pathsep + env.get("PATH", "")
        proc = subprocess.run([executable, "--version"], capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=30, env=env)
        tools["semgrep"] = {"available": proc.returncode == 0, "optional": True,
                            "version": proc.stdout.strip()[:200], "error": proc.stderr.strip()[:300] if proc.returncode else ""}
    except (OSError, subprocess.SubprocessError) as exc:
        tools["semgrep"] = {"available": False, "optional": True, "error": str(exc)}
    paths = {}
    for name, path in runtime_paths().items():
        try:
            path.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryFile(dir=path) as handle:
                handle.write(b"preflight")
            paths[name] = {"path": str(path), "writable": True}
        except OSError as exc:
            paths[name] = {"path": str(path), "writable": False, "error": str(exc)}
    return {"python": sys.version.split()[0], "platform": sys.platform, "tools": tools, "paths": paths}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-tools", action="store_true", help="Exit nonzero unless the complete core static toolchain works")
    args = parser.parse_args()
    report = diagnose()
    print(json.dumps(report, indent=2))
    ok = all(p["writable"] for p in report["paths"].values())
    if args.require_tools:
        ok = ok and all(report["tools"][name]["available"] for name in ("java", "jadx", "apktool", "androguard"))
    sys.exit(0 if ok else 1)
