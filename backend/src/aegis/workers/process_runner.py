"""Bounded child-process analysis; only the parent commits scan results."""
import json
import math
import os
from pathlib import Path
from queue import Empty, Queue
import signal
import subprocess
import sys
import tempfile
from threading import Thread
import time

from aegis.artifacts.paths import runtime_paths


def _command(request_path):
    return [sys.executable, "-m", "aegis.workers.process", str(request_path)]


def _terminate(process):
    if process.poll() is not None:
        return
    if os.name == "nt":
        import psutil
        try:
            children = psutil.Process(process.pid).children(recursive=True)
        except psutil.NoSuchProcess:
            process.wait(timeout=15)
            return
        # taskkill can be denied even when our own process handles can terminate the tree.
        for child in reversed(children):
            try:
                child.kill()
            except psutil.NoSuchProcess:
                pass
        process.kill()
        process.wait(timeout=15)
        _, alive = psutil.wait_procs(children, timeout=15)
        if alive:
            raise RuntimeError("Analysis worker descendants did not terminate")
        return
    else:
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=15)


def analyze_in_process(scan_id, file_path, filename, ext, use_jadx, use_apktool, *, update_job, use_semgrep=True, input_only=False):
    timeout = float(os.environ.get("AEGIS_SCAN_TIMEOUT", "3600"))
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("AEGIS_SCAN_TIMEOUT must be positive")
    temporary_root = runtime_paths()["tmp"]
    temporary_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="worker-", dir=temporary_root) as temporary:
        workspace = Path(temporary)
        request_path = workspace / "request.json"
        output = workspace / "result.json"
        request_path.write_text(json.dumps({
            "scan_id": scan_id, "file_path": str(Path(file_path).resolve()), "filename": filename,
            "use_semgrep": use_semgrep, "ext": ext, "use_jadx": use_jadx, "use_apktool": use_apktool, "output": str(output),
            "input_only": input_only,
        }), encoding="utf-8")
        env = dict(os.environ, AEGIS_TEMP_DIR=str(workspace / "tmp"), PYTHONIOENCODING="utf-8")
        events = Queue()
        log_path = runtime_paths()["logs"] / f"worker-{scan_id}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("w", encoding="utf-8") as log:
            process = subprocess.Popen(_command(request_path), env=env, stdout=subprocess.PIPE, stderr=log,
                                       text=True, encoding="utf-8", errors="replace",
                                       start_new_session=os.name != "nt",
                                       creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            update_job(scan_id, worker_launcher_pid=process.pid)

            def read_events():
                try:
                    for line in process.stdout:
                        events.put(line)
                finally:
                    events.put(None)

            reader = Thread(target=read_events, daemon=True)
            reader.start()
            deadline = time.monotonic() + timeout
            try:
                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Analysis worker exceeded {timeout:g} seconds")
                    try:
                        line = events.get(timeout=min(.5, max(.001, deadline - time.monotonic())))
                    except Empty:
                        continue
                    if line is None:
                        break
                    if line.startswith("AEGIS_EVENT "):
                        message = json.loads(line[len("AEGIS_EVENT "):])
                        if message.get("scan_id") != scan_id:
                            raise RuntimeError("Worker progress identity mismatch")
                        update_job(scan_id, **message["changes"])
                code = process.wait(timeout=max(.001, deadline - time.monotonic()))
                if code:
                    raise RuntimeError(f"Analysis worker exited with code {code}; inspect {log_path.name}")
                if not output.is_file():
                    raise RuntimeError("Analysis worker returned no results")
                result = json.loads(output.read_text(encoding="utf-8"))
                if result.get("scan_id") != scan_id:
                    raise RuntimeError("Worker result identity mismatch")
                return result
            finally:
                _terminate(process)
                reader.join(timeout=2)
                process.stdout.close()
