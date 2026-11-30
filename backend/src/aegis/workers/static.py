"""Static scan execution, independent of FastAPI and API startup."""
import logging
from pathlib import Path
import traceback

from aegis.scans import targets as scan_targets
from aegis.artifacts.storage import cleanup_expired
from aegis.identity.audit import log_event as _audit
from aegis.persistence.database import save_scan
from aegis.json_utils import safe_results
from aegis.integrations.webhooks import fire_scan_event; from aegis.integrations.webhooks import build_scan_summary

try:
    from aegis.intake.decompiler import decompile_apk
    DECOMPILER_AVAILABLE = True
except ImportError:
    DECOMPILER_AVAILABLE = False

log = logging.getLogger("aegis.worker")


def analyze_scan(scan_id, file_path, filename, ext, use_jadx, use_apktool, *, update_job, use_semgrep=True):
    """Run preparation/analysis without committing results or deleting the input."""
    # Resolve the scan target (ingestion layer). Everything below is target-
    # agnostic — the intelligence pipeline is identical across targets.
    target = scan_targets.resolve_target(ext)
    if target is None:
        raise ValueError(f"Unsupported scan target extension: {ext}")

    # Reject oversized archives before external decompilers process them.
    from aegis.intake.archive import validate_archive
    validate_archive(file_path)

    update_job(
        scan_id,
        status="running",
        stage="preparing",
        progress=10,
        message="Preparing package",
        filename=filename,
        platform=target.platform,
    )

    # Prepare step — only targets that declare needs_decompile run it (APK).
    # Future non-APK targets will ingest inside their analyzer.
    artifacts: dict = {}
    decompile_info = None
    if target.needs_decompile:
        decompile_info = {"tools_used": [], "errors": [], "jadx_dir": None, "apktool_dir": None,
                          "tool_status": {"jadx": "skipped" if not use_jadx else "unavailable",
                                          "apktool": "skipped" if not use_apktool else "unavailable"}}
    if target.needs_decompile and DECOMPILER_AVAILABLE and (use_jadx or use_apktool):
        try:
            update_job(
                scan_id,
                stage="decompiling",
                progress=34,
                message="Decompiling and indexing",
            )
            log.info(f"[{scan_id}] Decompiling...")
            info = decompile_apk(str(file_path), scan_id, use_jadx=use_jadx, use_apktool=use_apktool)
            artifacts = {"jadx_dir": info.get("jadx_dir"), "apktool_dir": info.get("apktool_dir")}
            decompile_info = info
            log.info(f"[{scan_id}] Decompile done: {info.get('tools_used', [])}")
        except Exception as e:
            log.warning(f"[{scan_id}] Decompile error: {e}")
            decompile_info["errors"].append(str(e))
            for tool, status in decompile_info["tool_status"].items():
                if status != "skipped":
                    decompile_info["tool_status"][tool] = "failed"

    update_job(
        scan_id,
        stage="analyzing",
        progress=68,
        message="Running static analysis",
    )

    artifacts["use_semgrep"] = use_semgrep
    results = target.analyze(str(file_path), scan_id, filename, artifacts)

    # Only the decompiling ingestion path stamps decompile_info here; other
    # targets populate their own inside the analyzer, so don't clobber it.
    if decompile_info is not None:
        results["decompile_info"] = decompile_info

    return results


def run_scan_job(
    scan_id: str,
    file_path: Path,
    filename: str,
    ext: str,
    use_jadx: bool,
    use_apktool: bool,
    *, update_job, active_ids=lambda: set(), isolated=False, use_semgrep=True,
):
    try:
        if isolated:
            from .process_runner import analyze_in_process
            results = analyze_in_process(scan_id, file_path, filename, ext, use_jadx, use_apktool,
                                         update_job=update_job, **({"use_semgrep": False} if not use_semgrep else {}))
        else:
            results = analyze_scan(scan_id, file_path, filename, ext, use_jadx, use_apktool,
                                   update_job=update_job, **({"use_semgrep": False} if not use_semgrep else {}))

        update_job(
            scan_id,
            stage="finalizing",
            progress=92,
            message="Finalizing results",
        )

        clean = safe_results(results)

        save_scan(clean)
        metadata = update_job(scan_id) or {}
        if metadata.get("owner"):
            from aegis.persistence.database import get_conn
            with get_conn() as connection:
                connection.execute("UPDATE scans SET owner=? WHERE scan_id=?", (metadata["owner"], scan_id))

        update_job(
            scan_id,
            status="completed",
            stage="completed",
            progress=100,
            message="Analysis complete",
            result=clean,
            findings_count=len(clean.get("findings", [])),
            app_name=clean.get("app_name") or filename,
        )
        log.info(f"[{scan_id}] Done - {len(clean.get('findings', []))} findings")
        _audit("scan.completed", scan_id=scan_id, detail={
            "score": clean.get("score", {}).get("score"),
            "findings": len(clean.get("findings", [])),
            "platform": clean.get("platform", ""),
        })
        try:
            fire_scan_event("scan.completed", build_scan_summary(clean))
        except Exception:
            pass
    except Exception as e:
        detail = f"Analysis error: {str(e)}"
        log.error(f"[{scan_id}] Analysis failed: {e}\n{traceback.format_exc()}")
        update_job(
            scan_id,
            status="failed",
            stage="failed",
            message=detail,
            detail=detail,
        )
        try:
            fire_scan_event("scan.failed", {"scan_id": scan_id, "status": "failed", "error": detail})
        except Exception:
            pass
    finally:
        try:
            file_path.unlink(missing_ok=True)
        except Exception:
            pass
        # Opportunistic cleanup of stale scan dirs. Cheap (just stats dir mtimes).
        try:
            cleanup_expired(active_ids=active_ids())
        except Exception:
            pass




def run_isolated_scan_job(*args, **kwargs):
    """Default executor: device/tool failures cannot terminate the API process."""
    return run_scan_job(*args, **kwargs, isolated=True)
