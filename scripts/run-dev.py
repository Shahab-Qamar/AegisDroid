"""Shared native development supervisor; setup is a separate explicit step."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from aegis.artifacts.paths import runtime_paths; from aegis.artifacts.paths import runtime_environment


def main(no_browser=False):
    backend_port = int(os.environ.get('AEGIS_BACKEND_PORT', '9005'))
    frontend_port = int(os.environ.get('AEGIS_FRONTEND_PORT', '5173'))
    node = shutil.which("node")
    vite = ROOT / "frontend/node_modules/vite/bin/vite.js"
    if not node or not vite.is_file():
        raise RuntimeError("Frontend dependencies missing; run setup-aegis first")
    for port in (backend_port, frontend_port):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
    paths = runtime_paths()
    if (paths["home"] / "migration-in-progress.json").exists():
        raise RuntimeError("Runtime migration is incomplete; review its backup/manifest before starting")
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, **runtime_environment())
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    subprocess.run([sys.executable, "-m", "aegis.preflight", "--require-tools"], env=env, check=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    children, streams = [], []
    try:
        for name, command, cwd in (
            ("backend", [sys.executable, "-m", "uvicorn", "aegis.app:app", "--host", "127.0.0.1", "--port", str(backend_port)], ROOT / "backend"),
            ("frontend", [node, str(vite), "--host", "127.0.0.1", "--port", str(frontend_port), "--strictPort"], ROOT / "frontend"),
        ):
            stream = (paths["logs"] / f"{name}-{timestamp}.log").open("w", encoding="utf-8")
            streams.append(stream)
            children.append(subprocess.Popen(command, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT))
        pending = {f"http://127.0.0.1:{backend_port}/api/health", f"http://127.0.0.1:{frontend_port}/api/health", f"http://127.0.0.1:{frontend_port}/"}
        deadline = time.monotonic() + 120
        while pending and time.monotonic() < deadline:
            if any(child.poll() is not None for child in children):
                raise RuntimeError(f"Service exited; inspect {paths['logs']}")
            for url in tuple(pending):
                try:
                    with urllib.request.urlopen(url, timeout=30) as response:
                        if url.endswith("/api/health"):
                            health = json.load(response)
                            if health.get("status") != "ok" or not health.get("db"):
                                continue
                        pending.remove(url)
                except (OSError, ValueError):
                    pass
            if pending:
                time.sleep(.5)
        if pending:
            raise RuntimeError(f"Startup health failed; inspect {paths['logs']}")
        print(f"Aegis Droid running: http://127.0.0.1:{frontend_port}/\nRuntime: {paths['home']}\nData: {paths['data']}\nArtifacts: {paths['scans']}\nLogs: {paths['logs']}", flush=True)
        if not no_browser:
            webbrowser.open(f"http://127.0.0.1:{frontend_port}/")
        while all(child.poll() is None for child in children):
            time.sleep(1)
        raise RuntimeError("Service exited unexpectedly")
    finally:
        for child in reversed(children):
            if child.poll() is None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(child.pid), "/T", "/F"], capture_output=True)
                else:
                    child.terminate()
        for child in children:
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
        for stream in streams:
            stream.close()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    try:
        main(args.no_browser)
    except KeyboardInterrupt:
        pass
