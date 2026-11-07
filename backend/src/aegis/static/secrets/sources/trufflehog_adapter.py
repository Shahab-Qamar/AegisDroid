"""Optional TruffleHog CLI adapter; assessment remains in the existing pipeline."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from aegis.static.secrets.sources.fusion import merge_secret_streams


def _parse_output(output, roots: list[Path]) -> tuple[list[dict], int]:
    secrets = []
    rejected = 0
    seen = set()
    for row in output:
        if not row.strip():
            continue
        try:
            record = json.loads(row)
            location = record["SourceMetadata"]["Data"]["Filesystem"]
            path = Path(location["file"]).resolve()
            root = next((root for root in roots if path.is_relative_to(root)), None)
            if root is None:
                raise ValueError("source outside scan roots")
            line = int(location["line"])
            value = record.get("RawV2") or record.get("Raw")
            name = record["DetectorName"]
            if not isinstance(value, str) or not value or not isinstance(name, str) or line < 1:
                raise ValueError("missing secret or source location")
            # Use actual source text; CLI output alone is not source-line evidence.
            snippet = ""
            with path.open(encoding="utf-8", errors="replace") as source:
                for number, text in enumerate(source, 1):
                    if number == line:
                        snippet = text.rstrip("\r\n")
                        break
            if not snippet:
                raise ValueError("source line unavailable")
            key = (name, value, str(path), line)
            if key in seen:
                continue
            seen.add(key)
            secrets.append({
                "name": name, "value": value, "file_path": path.relative_to(root).as_posix(),
                "full_path": str(path), "line": line, "snippet": snippet,
                "category": "Embedded Secret", "severity": "medium",
                "source": "TruffleHog", "detected_by": ["TruffleHog"],
                "sources": [{"engine": "TruffleHog", "rule_id": name,
                             "verification": "not_requested"}],
            })
        except (ValueError, TypeError, KeyError, OSError):
            rejected += 1
    return secrets, rejected


def run_into(results: dict, source_dirs: list[str], *, timeout: int = 120) -> dict:
    """Detect offline, fuse candidates, and persist truthful execution diagnostics."""
    command = shutil.which("trufflehog")
    status = {"available": bool(command), "execution_status": "skipped",
              "reason": "engine unavailable", "verification": "not_requested",
              "finding_count": 0}
    results["trufflehog"] = status
    if not command:
        return status
    roots = list(dict.fromkeys(Path(p).resolve() for p in source_dirs if Path(p).is_dir()))
    if not roots:
        status["reason"] = "no source directories"
        return status
    args = [command, "filesystem", "--json", "--no-update", "--no-verification",
            "--concurrency=2", *map(str, roots)]
    # Files avoid pipe deadlocks and retain complete JSON rows after a timeout.
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        try:
            process = subprocess.Popen(args, stdout=stdout, stderr=stderr)
            try:
                code = process.wait(timeout=timeout)
                status.update(execution_status="completed" if code == 0 else "partial",
                              reason="" if code == 0 else "engine returned an error",
                              exit_code=code)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   check=False)
                process.kill()
                process.wait()
                status.update(execution_status="partial", reason="timeout")
            stdout.seek(0)
            secrets, rejected = _parse_output(stdout, roots)
            status["finding_count"] = len(secrets)
            status["rejected_records"] = rejected
            if rejected:
                reason = "; ".join(filter(None, [status["reason"], "some output records lack usable evidence"]))
                status.update(execution_status="partial", reason=reason)
            # Fusion collapses equal values; retain their locations in provenance.
            locations = {}
            for secret in secrets:
                locations.setdefault((secret["name"], secret["value"]), []).append(
                    {"file_path": secret["file_path"], "line": secret["line"]})
            for secret in secrets:
                secret["sources"][0]["locations"] = locations[(secret["name"], secret["value"])]
            status["fusion"] = merge_secret_streams(results, secrets)
        except OSError:
            status.update(execution_status="error", reason="engine could not start or output could not be read")
    return status
