"""Run with backend/.venv Python: preflight.py [--require-tools]. No scans."""
import argparse
import json
import sys
import tempfile

from aegis.artifacts.paths import runtime_paths
from aegis.intake.tools import resolve_tool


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
