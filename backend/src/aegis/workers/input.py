"""Initial APK preparation/manifest worker; later detector engines are not loaded."""
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import re

from aegis.artifacts.paths import runtime_paths, temporary_workspace
from aegis.artifacts.storage import persist_tree, scan_root
from aegis.intake.archive import extract_archive; from aegis.intake.archive import validate_archive
from aegis.intake.decompiler import decompile_apk
from aegis.static.android.manifest import _parse_manifest
from aegis.static.android.manifest_permissions import _analyze_permissions
from aegis.static.android.manifest_components import _analyze_components
from aegis.static.android.cert_analyzer import analyze_certificate
from aegis.json_utils import safe_results
from aegis.persistence.results import write_results_file

log = logging.getLogger("aegis.input")


def result_path(scan_id):
    if not isinstance(scan_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", scan_id):
        raise ValueError("Invalid scan identity")
    return runtime_paths()["data"] / "scans" / scan_id / "results.json"


def load_results(scan_id):
    try:
        return json.loads(result_path(scan_id).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def analyze_scan(scan_id, file_path, filename, ext, use_jadx, use_apktool, *, update_job, use_semgrep=True):
    if ext != ".apk":
        raise ValueError("Only APK input is supported")
    validate_archive(file_path)
    update_job(scan_id, stage="decompiling", progress=25, message="Preparing APK sources")
    tools = decompile_apk(str(file_path), scan_id, use_jadx=use_jadx, use_apktool=use_apktool)
    result = {
        "scan_id": scan_id, "filename": filename, "platform": "android",
        "scan_time": datetime.now(timezone.utc).isoformat(), "analysis_scope": "input_manifest",
        "app_info": {}, "findings": [], "permissions": {"all": [], "dangerous": []},
        "attack_surface": {"activities": [], "services": [], "receivers": [], "providers": []},
        "certificate": {}, "decompile_info": tools,
    }
    sha256, md5, size = hashlib.sha256(), hashlib.md5(), 0
    with Path(file_path).open("rb") as source:
        while chunk := source.read(1024 * 1024):
            sha256.update(chunk)
            md5.update(chunk)
            size += len(chunk)
    result["app_info"].update(sha256=sha256.hexdigest(), md5=md5.hexdigest(), size_mb=round(size / 1024**2, 2))
    update_job(scan_id, stage="analyzing", progress=60, message="Reading manifest and APK metadata")
    from androguard.core.apk import APK
    apk = APK(str(file_path))
    if not apk.is_valid_APK():
        raise ValueError("APK has no valid Android manifest")
    with temporary_workspace() as extracted:
        extract_archive(file_path, extracted)
        result["source_retention"] = persist_tree(extracted, scan_id, "apk_extract", extra_binary_dump=True)
        _parse_manifest(apk, result)
        _analyze_permissions(apk, result)
        _analyze_components(apk, extracted, result)
    files = apk.get_files()
    result["file_inventory"] = {
        "dex_files": [name for name in files if re.fullmatch(r"classes\d*\.dex", name)],
        "native_libraries": [name for name in files if name.startswith("lib/") and name.endswith(".so")],
        "resource_files": sum(name.startswith("res/") for name in files),
        "total_files": len(files),
    }
    decoded = scan_root(scan_id) / "apktool" / "AndroidManifest.xml"
    if result.get("manifest_xml") and not decoded.exists():
        decoded.parent.mkdir(parents=True, exist_ok=True)
        decoded.write_text(result["manifest_xml"], encoding="utf-8")
    analyze_certificate(str(file_path), result)
    result["severity_summary"] = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for finding in result["findings"]:
        severity = finding.get("severity", "info").lower()
        result["severity_summary"][severity if severity in result["severity_summary"] else "info"] += 1
        if finding.get("rule_id", "").startswith(("manifest_", "permissions_")):
            finding.setdefault("file_path", "AndroidManifest.xml")
    return result


def run_scan_job(scan_id, file_path, filename, ext, use_jadx, use_apktool, *, update_job, active_ids=None, use_semgrep=True):
    from .process_runner import analyze_in_process
    try:
        result = analyze_in_process(scan_id, file_path, filename, ext, use_jadx, use_apktool,
                                    update_job=update_job, input_only=True)
        clean = safe_results(result)
        write_results_file(result_path(scan_id), clean)
        update_job(scan_id, status="completed", stage="completed", progress=100,
                   message="APK and manifest analysis complete", findings_count=len(clean["findings"]),
                   app_name=clean.get("app_name") or filename)
    except Exception:
        log.exception("Initial APK scan %s failed", scan_id)
        update_job(scan_id, status="failed", stage="failed", message="APK analysis failed; inspect worker logs")
    finally:
        Path(file_path).unlink(missing_ok=True)
