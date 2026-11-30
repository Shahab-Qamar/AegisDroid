"""Combine durable job state and saved results without API startup."""
from datetime import datetime, timezone
import logging

from aegis.json_utils import safe_results

log = logging.getLogger("aegis")


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def scan_status_response(scan_id: str, jobs, load_results=None) -> dict | None:
    job = jobs.get(scan_id)
    if job:
        if job.get("status") == "completed" and load_results is not None:
            results = load_results(scan_id)
            if results:
                job["result"] = safe_results(results)
        return job

    if load_results is not None:
        try:
            results = load_results(scan_id)
            if results:
                safe = safe_results(results)
                return {
                    "scan_id": scan_id,
                    "status": "completed",
                    "stage": "completed",
                    "progress": 100,
                    "message": "Analysis complete",
                    "app_name": safe.get("app_name") or safe.get("filename") or scan_id,
                    "filename": safe.get("filename"),
                    "platform": safe.get("platform"),
                    "findings_count": len(safe.get("findings", [])),
                    "result": safe,
                    "created_at": safe.get("scan_time") or _utcnow(),
                    "updated_at": _utcnow(),
                }
        except Exception as e:
            log.warning(f"[{scan_id}] Failed to read completed scan from DB: {e}")

    return None
