"""
Semgrep adapter (Aegis Droid 2.0, Phase 2.4).

The concrete :class:`SastAdapter` for Semgrep. It ONLY executes Semgrep, parses its
SARIF, and converts to canonical findings (via the shared ``adapter.sarif_to_canonical``)
— it does not embed, vendor or modify rules, and it builds no Semgrep-specific reporting.
Findings flow into the same canonical pipeline as Aegis Droid Native / APKLeaks.

Graceful + cheap when Semgrep is absent: ``available()`` is cached, so a scan without
Semgrep in the active Python environment or PATH pays a single lookup and short-circuits — zero impact on
Android scan performance (the existing behavior). Project detection runs only the
rule packs relevant to the detected languages.
"""
from __future__ import annotations

from aegis.config import load_configuration as _load_configuration
_load_configuration()

import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from threading import local

from aegis.static.code.sast import config
from aegis.static.code.sast.adapter import SastAdapter; from aegis.static.code.sast.adapter import sarif_to_canonical

log = logging.getLogger("aegis.sast.semgrep")

SEMGREP_TIMEOUT = int(os.environ.get("AEGIS_SEMGREP_TIMEOUT", "90"))   # overall cap (s)
SEMGREP_FILE_TIMEOUT = os.environ.get("AEGIS_SEMGREP_FILE_TIMEOUT", "10")  # per-file (s)
MAX_FINDINGS = int(os.environ.get("AEGIS_SEMGREP_MAX_FINDINGS", "300"))


def resolve_semgrep():
    search_path = os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", "")
    return shutil.which("semgrep", path=search_path)


def _run_semgrep_process(cmd, timeout):
    """Bound the engine tree without waiting on descendant-owned output pipes.

    On Windows subprocess.run(capture_output=True) can wait indefinitely while
    draining pipes after killing only the CLI, if semgrep-core still owns them.
    Files avoid pipe-reader joins; terminate the owned process tree on timeout.
    """
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        # Semgrep writes Unicode rule metadata to SARIF using Python's file encoding.
        env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0", PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
        if os.path.isabs(cmd[0]):
            env["PATH"] = os.path.dirname(cmd[0]) + os.pathsep + env.get("PATH", "")
        proc = subprocess.Popen(cmd, stdout=stdout, stderr=stderr, env=env,
                                start_new_session=os.name != "nt")
        try:
            proc.wait(timeout=timeout)
        except BaseException:
            try:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=10)
                else:
                    os.killpg(proc.pid, signal.SIGKILL)
            except (OSError, subprocess.TimeoutExpired):
                pass
            if proc.poll() is None:
                proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            raise
        stderr.seek(0)
        return subprocess.CompletedProcess(cmd, proc.returncode,
                                           stderr=stderr.read(65536).decode("utf-8", errors="replace"))


class SemgrepAdapter(SastAdapter):
    name = "Semgrep"

    def __init__(self) -> None:
        self._available: bool | None = None  # cached binary check
        self._command = "semgrep"
        self._execution = local()

    # ── availability (cached) ────────────────────────────────────────────────
    def available(self) -> bool:
        if self._available is None:
            executable = resolve_semgrep()
            self._available = executable is not None
            if executable:
                self._command = executable
        return self._available

    def languages_for(self, platform: str | None, framework: str | None = None) -> list[str]:
        return config.languages_for(platform, framework)

    def configs_for(self, platform: str | None, framework: str | None = None) -> list[str]:
        return config.configs_for_project(platform, framework)

    # ── run ──────────────────────────────────────────────────────────────────
    def run(self, scan_dirs: list[str], *, platform: str | None = None,
            framework: str | None = None) -> list[dict]:
        """Execute Semgrep over the project-relevant rule packs and return canonical
        findings. Safe + no-op ([]) when Semgrep is absent or no packs apply."""
        self._execution.status = "skipped"
        self._execution.raw_count = None
        self._execution.reason = "engine unavailable"
        if not self.available():
            return []
        valid_dirs = [d for d in (scan_dirs or []) if d and os.path.exists(d)]
        if not valid_dirs:
            self._execution.reason = "no valid input directories"
            return []
        configs = self.configs_for(platform, framework)
        from aegis.integrations.policy import benchmark
        if benchmark() and any(not os.path.isfile(cfg) for cfg in configs):
            self._execution.reason = "registry configuration unavailable in benchmark mode"
            return []
        if not configs:
            self._execution.reason = "no applicable rule packs"
            log.info("[semgrep] no rule packs apply to platform=%s framework=%s", platform, framework)
            return []

        sarif_path = os.path.join(tempfile.gettempdir(), f"aegis_droid_semgrep_{os.getpid()}_{int(time.time()*1000)}.sarif")
        cmd = [self._command, "--sarif", "--output", sarif_path, "--no-git-ignore",
               "--quiet", "--timeout", str(SEMGREP_FILE_TIMEOUT), "--max-memory", "1000", "--jobs", "4"]
        for cfg in configs:
            cmd += ["--config", cfg]
        cmd += valid_dirs
        try:
            proc = _run_semgrep_process(cmd, timeout=SEMGREP_TIMEOUT)
            if proc.returncode not in (0, 1):  # 0 = no findings, 1 = findings; 2+ = fatal
                self._execution.status = "error"
                self._execution.reason = f"engine exit {proc.returncode}"
                log.warning("[semgrep] exit %s: %s", proc.returncode, (proc.stderr or "")[:200])
                return []
            if not (os.path.exists(sarif_path) and os.path.getsize(sarif_path) > 0):
                self._execution.status = "error"
                self._execution.reason = "missing SARIF output"
                return []
            with open(sarif_path, "r", encoding="utf-8", errors="replace") as f:
                sarif = json.load(f)
            runs = sarif.get("runs") if isinstance(sarif, dict) else None
            if (sarif.get("version") != "2.1.0" or not isinstance(runs, list) or not runs
                    or any(not isinstance(run, dict) or not (run.get("tool") or {}).get("driver", {}).get("name")
                           or not isinstance(run.get("results", []), list) for run in runs)):
                self._execution.status = "error"
                self._execution.reason = "invalid SARIF output"
                return []
            findings = sarif_to_canonical(sarif, valid_dirs, source_name=self.name, max_findings=MAX_FINDINGS)
            notifications = [n for run in sarif.get("runs", []) for invocation in run.get("invocations", [])
                             for n in invocation.get("toolExecutionNotifications", []) if n.get("level") == "error"]
            failed = any(invocation.get("executionSuccessful") is False for run in runs
                         for invocation in run.get("invocations", []))
            raw_count = sum(len(run.get("results", [])) for run in runs)
            self._execution.raw_count = raw_count
            limited = len(findings) >= MAX_FINDINGS and raw_count > len(findings)
            reasons = []
            if notifications or failed:
                reasons.append("SARIF reports execution errors")
            if limited:
                reasons.append("Retained finding output limit reached")
            self._execution.status = "partial" if reasons else "completed"
            self._execution.reason = "; ".join(reasons)
            return findings
        except subprocess.TimeoutExpired:
            self._execution.status = "error"
            self._execution.reason = "timeout"
            log.warning("[semgrep] timed out after %ss", SEMGREP_TIMEOUT)
            return []
        except Exception:
            self._execution.status = "error"
            self._execution.reason = "engine/output processing failed"
            log.exception("[semgrep] run failed")
            return []
        finally:
            try:
                os.unlink(sarif_path)
            except OSError:
                pass

    # ── pipeline convenience: append + metrics ───────────────────────────────
    def run_into(self, results: dict, scan_dirs: list[str], *, platform: str | None = None,
                 framework: str | None = None) -> dict:
        """Run and append canonical findings to ``results["findings"]`` (no cross-engine
        de-dup here — Finding Fusion merges duplicates and credits every engine).
        Returns metrics for scan_metrics."""
        metrics = {"ran": False, "execution_status": "skipped", "reason": "engine unavailable", "available": self.available(), "finding_count": 0,
                   "configs": self.configs_for(platform, framework)}
        t0 = time.perf_counter()
        found = self.run(scan_dirs, platform=platform, framework=framework)
        metrics["duration_ms"] = int((time.perf_counter() - t0) * 1000)
        metrics["execution_status"] = getattr(self._execution, "status", "error")
        metrics["reason"] = getattr(self._execution, "reason", "execution status unavailable")
        metrics["ran"] = metrics["execution_status"] in ("completed", "partial")
        metrics["finding_count"] = len(found)
        metrics["raw_result_count"] = getattr(self._execution, "raw_count", None)
        metrics["retained_limit"] = MAX_FINDINGS
        results.setdefault("findings", []).extend(found)
        # Surface engine + pack provenance for the report / diagnostics.
        results.setdefault("sast_engines", {})[self.name] = {
            "ran": metrics["ran"], "execution_status": metrics["execution_status"], "reason": metrics["reason"],
            "findings": len(found), "configs": metrics["configs"],
        }
        log.info("[semgrep] %s/%s | findings=%d configs=%s", platform, framework, len(found), metrics["configs"])
        return metrics


# Module-level singleton.
SEMGREP = SemgrepAdapter()
