
from aegis.config import load_configuration as _load_configuration
_load_configuration()
import os
import re
import json
import hashlib
import tempfile
import traceback
import time
import logging

log = logging.getLogger("aegis.android")

def _stage(scan_id: str, name: str, t0: float):
    log.info(f"[{scan_id}] stage={name} took={int((time.perf_counter()-t0)*1000)}ms")
from pathlib import Path
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from xml.etree import ElementTree as ET
from urllib.parse import urlparse

from aegis.static.common import ns; from aegis.static.common import DANGEROUS_PERMISSIONS; from aegis.static.common import SDK_SIGNATURES; from aegis.static.common import is_signature_or_system_permission; from aegis.static.common import scan_files_for_secrets; from aegis.static.common import scan_text_for_secrets; from aegis.static.common import extract_urls; from aegis.static.common import sort_findings; from aegis.static.common import sort_findings_by_priority; from aegis.static.common import SEVERITY_ORDER; from aegis.static.common import shannon_entropy; from aegis.static.common import rule_slug; from aegis.static.common import normalize_severity; from aegis.static.common import compute_severity_summary; from aegis.static.common import dedupe_findings
from aegis.artifacts import storage as scan_storage
from aegis.intake.archive import extract_archive
from aegis.static.android.manifest_flags import _check_app_flags
from aegis.static.android.manifest_permissions import _analyze_permissions; from aegis.static.android.manifest_permissions import _NORMAL_PERMISSION_DESCS
from aegis.static.android import manifest_components as _manifest_components
from aegis.static.android.manifest_components import _sdk_int; from aegis.static.android.manifest_components import _detect_strandhogg2; from aegis.static.android.manifest_components import _perm_strength; from aegis.static.android.manifest_components import _exported_severity; from aegis.static.android.manifest_components import _permission_protection_level; from aegis.static.android.manifest_components import _STRANDHOGG2_FIXED_SDK; from aegis.static.android.manifest_components import _STRANDHOGG2_SENSITIVE; from aegis.static.android.manifest_components import _PERM_STRENGTH
from aegis.static.android.manifest import _expand_android_icon_reference; from aegis.static.android.manifest import _extract_android_app_icon; from aegis.static.android.manifest import _normalize_protection_level; from aegis.static.android.manifest import _parse_manifest; from aegis.static.android.manifest import _read_android_icon_candidate; from aegis.static.android.manifest import _sdk_to_version
from aegis.static.sources.source_corpus import SourceCorpus; from aegis.static.sources.source_corpus import printable_text
from aegis.correlation import reachability as reachability_engine
from aegis.assessment.risk import trust_engine
from aegis.assessment.findings import normalization as finding_model
from aegis.static.code.code_analyzer import run_android_sast; from aegis.static.code.code_analyzer import resolve_sql_raw_query_severity; from aegis.static.code.code_analyzer import refine_hardcoded_key_evidence; from aegis.static.code.code_analyzer import refine_credential_logging_severity
from aegis.static.code.semgrep_runner import run_semgrep; from aegis.static.code.semgrep_runner import semgrep_available
from aegis.static.dependencies.osv_scanner import scan_dependencies
from aegis.static.sources.string_analyzer import analyze_strings; from aegis.static.sources.string_analyzer import suppress_crypto_string_presence_duplicates
from aegis.static.android.cert_analyzer import analyze_certificate
from aegis.static.native.elf_analyzer import analyze_elf_binaries
from aegis.assessment.risk.scoring import calculate_score
from aegis.integrations.checks.live_checks import check_firebase_db; from aegis.integrations.checks.live_checks import check_assetlinks; from aegis.integrations.checks.live_checks import check_s3_buckets; from aegis.integrations.checks.live_checks import analyze_file_inventory; from aegis.integrations.checks.live_checks import detect_obfuscation
from aegis.static.android.tracker_db import detect_trackers; from aegis.static.android.tracker_db import analyze_malware_permissions; from aegis.static.android.tracker_db import normalize_sdks
from aegis.static.android.api_analyzer import analyze_android_apis; from aegis.static.android.api_analyzer import extract_emails_from_app; from aegis.static.android.api_analyzer import detect_apkid_features
from aegis.integrations.checks.domain_analyzer import check_domains
from aegis.static.network import network_intel
from aegis.static.network import cloud_config
from aegis.static.frameworks import flutter_analyzer
from aegis.static.frameworks import react_native_analyzer
from aegis.static.sources.evidence_scanner import scan_directory_for_secrets; from aegis.static.sources.evidence_scanner import scan_directory_for_ips; from aegis.static.sources.evidence_scanner import scan_directory_for_jwts; from aegis.static.sources.evidence_scanner import extract_urls
from aegis.artifacts.path_utils import relativize_path; from aegis.artifacts.path_utils import normalize_relative_path; from aegis.artifacts.path_utils import make_file_evidence
from aegis.correlation.legacy_chains import synthesize_attack_chains
from aegis.assessment.risk import posture_analyzer
from aegis.integrations.secret_validation import validate_secrets
from aegis.static.code.taint_analyzer import run_taint_analysis
from aegis.integrations.checks.virustotal import run_virustotal

try:
    # Silence androguard's loguru logger — its DEBUG output on AXML parsing
    # can emit tens of thousands of lines per APK and stalls scans under
    # Docker's log driver. Must be done BEFORE importing androguard.
    try:
        from loguru import logger as _loguru_logger
        _loguru_logger.remove()
        _loguru_logger.add(lambda _m: None, level="ERROR")
    except Exception:
        pass
    import logging as _stdlog
    for _name in ("androguard", "androguard.core", "androguard.core.axml",
                  "androguard.core.apk", "androguard.core.analysis"):
        _stdlog.getLogger(_name).setLevel(_stdlog.ERROR)
    os.environ.setdefault("LOGURU_LEVEL", "ERROR")

    try:
        from androguard.core.apk import APK as AndroAPK   # v3.x
    except ImportError:
        from androguard.core import APK as AndroAPK        # v4.x
    ANDROGUARD = True
except ImportError:
    ANDROGUARD = False


BEHAVIOR_RULES = {
    "Get SMS Messages": {
        "severity": "high",
        "title": "SMS Access Behavior Detected",
        "description": "Code paths that access SMS APIs were detected. This materially increases privacy and account-takeover risk, especially around OTP harvesting.",
        "impact": "Compromised or abused code paths can read OTPs, transactional SMS messages, and other sensitive user communications.",
        "recommendation": "Verify SMS access is essential and user-consented. Remove the capability from release builds where possible.",
        "cwe": "CWE-359",
        "masvs": "MASVS-PRIVACY-1",
        "owasp": "M6",
    },
    "Read/Write Contacts": {
        "severity": "high",
        "title": "Contact Book Access Behavior Detected",
        "description": "The app interacts with contact APIs and can enumerate or modify the user's address book.",
        "impact": "This expands privacy exposure and can enable large-scale data harvesting if abused.",
        "recommendation": "Validate business need, scope access tightly, and review how contact data is stored and transmitted.",
        "cwe": "CWE-359",
        "masvs": "MASVS-PRIVACY-1",
        "owasp": "M6",
    },
    "Get Cell Information": {
        "severity": "medium",
        "title": "Telephony / Device Identifier Access Detected",
        "description": "The app accesses telephony APIs that can expose IMEI, cell, or network identifiers.",
        "impact": "Device-unique identifiers can be used for tracking, profiling, or correlation across services.",
        "recommendation": "Prefer resettable identifiers and remove device identifiers unless strictly required.",
        "cwe": "CWE-359",
        "masvs": "MASVS-PRIVACY-1",
        "owasp": "M6",
    },
    "Get Subscriber ID": {
        "severity": "high",
        "title": "Subscriber Identifier Access Detected",
        "description": "The app contains code paths that retrieve IMSI or subscriber identifiers.",
        "impact": "Subscriber identifiers are highly sensitive and can be used for tracking and correlation.",
        "recommendation": "Eliminate IMSI/subscriber access unless mandatory for core telecom workflows.",
        "cwe": "CWE-359",
        "masvs": "MASVS-PRIVACY-1",
        "owasp": "M6",
    },
    "GPS Location": {
        "severity": "medium",
        "title": "Location Collection Behavior Detected",
        "description": "The app accesses GPS or location APIs.",
        "impact": "Precise location collection materially increases privacy impact and breach severity.",
        "recommendation": "Collect only when necessary and clearly gate the flows with runtime consent.",
        "cwe": "CWE-359",
        "masvs": "MASVS-PRIVACY-1",
        "owasp": "M6",
    },
    "Audio Record": {
        "severity": "high",
        "title": "Audio Recording Capability Detected",
        "description": "Microphone or audio recording APIs were found in the app.",
        "impact": "Abuse of these code paths can capture voice, ambient conversations, or other sensitive audio.",
        "recommendation": "Audit every microphone use case and ensure clear user awareness and consent.",
        "cwe": "CWE-359",
        "masvs": "MASVS-PRIVACY-1",
        "owasp": "M6",
    },
    "Accessibility Service": {
        "severity": "high",
        "title": "Accessibility Automation Capability Detected",
        "description": "Accessibility APIs were found. These can read screen content and perform actions on behalf of the user.",
        "impact": "Accessibility services are frequently abused in mobile malware and fraud tooling.",
        "recommendation": "Review whether accessibility support is essential and constrain privileged flows aggressively.",
        "cwe": "CWE-269",
        "masvs": "MASVS-PLATFORM-1",
        "owasp": "M1",
    },
    "Execute OS Command": {
        "severity": "high",
        "title": "OS Command Execution Primitive Detected",
        "description": "Runtime command execution APIs are present in the app.",
        "impact": "Command execution expands the impact of code injection or tainted input vulnerabilities.",
        "recommendation": "Remove shell execution where possible. Strictly control command arguments and inputs.",
        "cwe": "CWE-78",
        "masvs": "MASVS-CODE-4",
        "owasp": "M4",
    },
    "Dynamic Class and Dexloading": {
        "severity": "high",
        "title": "Dynamic Code Loading Detected",
        "description": "The app uses dynamic class loading or in-memory DEX loading APIs.",
        "impact": "Dynamic code loading weakens reviewability and can be abused to fetch or execute untrusted code.",
        "recommendation": "Remove dynamic loading from production where possible or enforce strong integrity controls.",
        "cwe": "CWE-94",
        "masvs": "MASVS-RESILIENCE-2",
        "owasp": "M8",
    },
    "Network Operations": {
        "severity": "low",
        "title": "Low-Level Network Socket Usage Detected",
        "description": "The app uses low-level network socket APIs beyond standard HTTP clients.",
        "impact": "Custom socket logic can bypass expected network-security controls and is worth reviewing during pentest.",
        "recommendation": "Review custom socket usage and verify TLS, certificate validation, and protocol hardening.",
        "cwe": "CWE-319",
        "masvs": "MASVS-NETWORK-1",
        "owasp": "M5",
    },
}

QUICK_INSIGHT_TITLES = (
    "Application is Debuggable",
    "Potentially Debuggable (Flag Missing)",
    "Debug Certificate Used to Sign APK",
    "Only APK Signature Scheme v1 Used",
    "Only Weak APK Signature Scheme Detected",
    "Exported Content Provider Without Permission",
    "Exported Intent to JS-Enabled WebView Attack Chain",
    "Session Recording SDK Present",
)


def _record_module_metric(results: dict, module: str, started_at: float, **extra):
    metrics = results.setdefault("scan_metrics", {"modules": {}, "cache": {}, "summary": {}})
    payload = {"duration_ms": int((time.perf_counter() - started_at) * 1000)}
    payload.update({k: v for k, v in extra.items() if v is not None})
    metrics.setdefault("modules", {})[module] = payload


def _timed_value(module: str, func, *args, **kwargs):
    started_at = time.perf_counter()
    value = func(*args, **kwargs)
    return module, value, int((time.perf_counter() - started_at) * 1000)


def _build_certificate_security_overview(certificate: dict, apk_path: str = "") -> dict:
    scheme = {entry.lower() for entry in (certificate or {}).get("scheme", [])}
    v4_enabled = bool(apk_path and os.path.exists(f"{apk_path}.idsig"))
    flags = {
        "v1": "v1" in scheme,
        "v2": "v2" in scheme,
        "v3": "v3" in scheme,
        "v4": v4_enabled,
    }
    if flags["v1"] and not (flags["v2"] or flags["v3"] or flags["v4"]):
        overall_status = "vulnerable"
        overall_text = "Vulnerable"
    elif flags["v2"] or flags["v3"] or flags["v4"]:
        overall_status = "secure"
        overall_text = "Secure"
    else:
        overall_status = "limited"
        overall_text = "Limited visibility"

    return {
        "v1": {"enabled": flags["v1"], "label": "Enabled (Weak)" if flags["v1"] else "Disabled"},
        "v2": {"enabled": flags["v2"], "label": "Enabled" if flags["v2"] else "Disabled (Missing)"},
        "v3": {"enabled": flags["v3"], "label": "Enabled" if flags["v3"] else "Disabled"},
        "v4": {"enabled": flags["v4"], "label": "Enabled" if flags["v4"] else "Disabled"},
        "overall": overall_text,
        "overall_status": overall_status,
        "janus_risk": flags["v1"] and not (flags["v2"] or flags["v3"] or flags["v4"]),
    }


def _apply_finding_validation_layer(results: dict):
    cache_stats = results.setdefault("scan_metrics", {}).setdefault("cache", {})
    cache_stats.setdefault("regex_cache", "enabled")
    cache_stats.setdefault("incremental_dedupe", "enabled")

    for finding in results.get("findings", []):
        validation_status = (finding.get("validation_status") or "detected").lower()
        confidence = finding.get("confidence")
        if isinstance(confidence, str):
            confidence = {"high": 85, "medium": 65, "low": 45}.get(confidence.lower(), 65)
            finding["confidence"] = confidence
        if confidence is None:
            confidence = 55 if validation_status in {"heuristic", "potential", "uncertain"} else 72
            finding["confidence"] = confidence

        if confidence < 60 or validation_status in {"heuristic", "potential", "uncertain"}:
            finding["confidence_label"] = "Low Confidence"
            finding.setdefault("validation_status", "heuristic")
        elif confidence < 80:
            finding["confidence_label"] = "Medium Confidence"
        else:
            finding["confidence_label"] = "High Confidence"

        finding.setdefault("description", finding.get("title", "Security finding detected."))
        finding.setdefault("recommendation", "Review the affected component and harden the implementation before release.")
        finding.setdefault("explanation", finding.get("description", ""))
        finding.setdefault("remediation", finding.get("recommendation", ""))

        evidence_path = finding.get("file_path", "")
        line = finding.get("line")
        if evidence_path:
            finding["evidence"] = f"{evidence_path}{f':{line}' if line else ''}"
        elif finding.get("file_evidence"):
            first = next((entry for entry in finding["file_evidence"] if entry.get("path")), None)
            if first:
                first_line = (first.get("lines") or [None])[0]
                finding["evidence"] = f"{first['path']}{f':{first_line}' if first_line else ''}"
        else:
            finding.setdefault("evidence", "Evidence requires analyst verification.")


def _build_quick_summary(results: dict):
    findings = results.get("findings", [])
    severity_counts = {
        level: len([finding for finding in findings if finding.get("severity") == level])
        for level in ("critical", "high", "medium", "low", "info")
    }
    key_issues = []
    seen = set()
    for finding in findings:
        title = finding.get("title", "")
        if (
            finding.get("severity") in {"critical", "high"}
            or any(token in title for token in QUICK_INSIGHT_TITLES)
        ) and title and title not in seen:
            seen.add(title)
            key_issues.append(title)
    debug_state = results.get("manifest_security", {}).get("debuggable", {})
    certificate_overview = results.get("certificate", {}).get("security_overview", {})
    secure_signals = []
    if debug_state.get("state") == "false":
        secure_signals.append("Debuggable flag explicitly disabled")
    if certificate_overview.get("overall_status") == "secure":
        secure_signals.append("Modern APK signature scheme detected")

    # Attack chains come from the v2 engine (projected to legacy keys so existing
    # readers keep working). The legacy _chain_data survives ONLY as a hint feeder
    # for pentest hints; it no longer defines quick_summary.attack_chain.
    from aegis.correlation.attack_chains import to_quick_summary
    chain_summary = to_quick_summary(results)
    chain_data = results.pop("_chain_data", None) or synthesize_attack_chains(results)
    chain_severity = chain_summary[0]["severity"] if chain_summary else "none"

    results["quick_summary"] = {
        "total_vulnerabilities": len([finding for finding in findings if finding.get("severity") != "info"]),
        "severity_counts": severity_counts,
        "key_critical_issues": key_issues[:6],
        "highlight_count": len(key_issues),
        "secure_signals": secure_signals,
        "attack_chain":   chain_summary,
        "pentest_hints":  chain_data.get("pentest_playbook", []),
        "chain_count":    len(chain_summary),
        "chain_severity": chain_severity,
    }
    results["view_modes"] = {
        "quick": {"recommended_tabs": ["dashboard", "findings", "manifest", "surface", "cert"]},
        "detailed": {"recommended_tabs": [tab for tab in ("dashboard", "findings", "source", "code", "manifest", "permissions", "surface", "cert", "domains", "binary", "api")]},
    }




# ─── SDK detection ────────────────────────────────────────────────────────────
def _detect_sdks(apk, tmpdir, results):
    found_sdks = []
    seen = set()
    all_packages = _collect_package_hints(apk, tmpdir, results)
    results["app_info"]["package_hints"] = sorted(all_packages)
    # RUN 33 — full DEX class inventory for tracker matching (statically-linked SDKs that never
    # appear in the manifest). Stashed transiently; the primary tracker pass pop()s it later.
    dex_classes = _collect_dex_classes(apk)
    results["_dex_classes"] = dex_classes
    try:
        for pkg_prefix, (sdk_name, category, sev) in SDK_SIGNATURES.items():
            if any(p.startswith(pkg_prefix) for p in all_packages):
                key = sdk_name
                if key not in seen:
                    seen.add(key)
                    found_sdks.append({
                        "name":     sdk_name,
                        "package":  pkg_prefix,
                        "category": category,
                        "severity": sev,
                    })
                    if sev in ("high", "medium"):
                        results["findings"].append({
                            "rule_id":        "sdk_debug_sensitive_detected",
                            "title":          f"Debug/Sensitive SDK Detected — {sdk_name}",
                            "severity":       sev,
                            "category":       "Third-Party SDKs",
                            "description":    f"`{sdk_name}` ({pkg_prefix}) detected in app. This SDK should not be present in production builds.",
                            "recommendation": "Remove debug SDKs from release builds using build variants.",
                        })
    except Exception:
        pass

    tracker_hits = detect_trackers(all_packages, class_names=dex_classes,
                                   endpoints=results.get("endpoints"))
    for tracker in tracker_hits:
        key = tracker.get("name")
        if key and key not in seen:
            seen.add(key)
            found_sdks.append({
                "name": tracker.get("name", ""),
                "package": tracker.get("pkg", ""),
                "category": tracker.get("category", ""),
                "severity": "high" if tracker.get("category") == "Session Replay" else "info",
                "url": tracker.get("url", ""),
            })

    _detect_session_recording_sdk_issues(tmpdir, all_packages, tracker_hits, results)
    results["sdks"] = normalize_sdks(found_sdks)






def _collect_package_hints(apk, tmpdir: str, results: dict) -> set[str]:
    packages = set()
    pkg = results.get("app_info", {}).get("package")
    if pkg:
        packages.add(pkg)

    try:
        components = list(apk.get_activities()) + list(apk.get_services()) + list(apk.get_receivers()) + list(apk.get_providers())
        for comp in components:
            parts = [part for part in comp.split(".") if part]
            for i in range(2, len(parts)):
                packages.add(".".join(parts[:i]))
    except Exception:
        pass

    manifest_xml = results.get("manifest_xml", "")
    for match in re.findall(r"\b([a-zA-Z_][\w]*(?:\.[a-zA-Z_][\w]*){1,})\b", manifest_xml):
        if len(match.split(".")) >= 2:
            packages.add(match)

    for root, _, files in os.walk(tmpdir):
        for fname in files:
            if not fname.endswith((".java", ".kt", ".smali", ".xml")):
                continue
            rel = normalize_relative_path(os.path.relpath(os.path.join(root, fname), tmpdir))
            parts = [part for part in rel.split("/") if part]
            if parts[:1] == ["smali"] or (len(parts) > 1 and parts[0].startswith("smali")):
                pkg_parts = parts[1:-1]
            else:
                pkg_parts = parts[:-1]
            cleaned = [part for part in pkg_parts if re.fullmatch(r"[A-Za-z_]\w*", part)]
            for i in range(2, len(cleaned) + 1):
                packages.add(".".join(cleaned[:i]))

    return {value for value in packages if "." in value}


def _collect_dex_classes(apk) -> set[str]:
    """Full dotted class-name inventory from the DEX class table (RUN 33 tracker surface).

    This is a class-TABLE read of the DEX bytes the APK object already holds — NOT a decompile
    or an AnalyzeAPK cross-ref pass. It exists because the manifest-derived package hints miss
    statically-linked SDKs (Google Analytics / Tag Manager ship classes that are never declared
    in the manifest). Best-effort: any failure yields an empty set and detection degrades to the
    manifest-prefix path."""
    names: set[str] = set()
    if apk is None:
        return names
    try:
        from androguard.core.dex import DEX
    except Exception:
        return names
    try:
        for dex_bytes in apk.get_all_dex():
            try:
                for raw in DEX(dex_bytes).get_classes_names():
                    # androguard yields "Lcom/foo/Bar;" — normalize to dotted "com.foo.Bar".
                    n = raw
                    if n.startswith("L") and n.endswith(";"):
                        n = n[1:-1]
                    names.add(n.replace("/", "."))
            except Exception:
                continue
    except Exception:
        return names
    return names


def _detect_session_recording_sdk_issues(tmpdir: str, all_packages: set[str], tracker_hits: list, results: dict):
    session_trackers = [tracker for tracker in tracker_hits if tracker.get("category") == "Session Replay"]
    if not session_trackers:
        return

    metadata = results.get("app_info", {}).get("manifest_metadata", [])
    text_hits = []
    id_pattern = re.compile(r"(?i)(appid|app_id|projectkey|project_key|api[_-]?key|token)[\"'\s:=/>\-]{1,12}([A-Za-z0-9._:-]{6,80})")

    for item in metadata:
        name = item.get("name", "")
        value = item.get("value", "")
        if name and value and not value.lower().startswith("@string/"):
            for tracker in session_trackers:
                tracker_name = tracker.get("name", "").split()[0].lower()
                tracker_pkg = tracker.get("pkg", "").lower()
                if tracker_name in name.lower() or tracker_pkg in name.lower():
                    text_hits.append(("AndroidManifest.xml", f"{name}={value}"))

    for root, _, files in os.walk(tmpdir):
        for fname in files:
            if not fname.endswith((".xml", ".json", ".properties", ".java", ".kt", ".smali")):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r", errors="replace") as handle:
                    content = handle.read()
            except Exception:
                continue
            lowered = content.lower()
            if not any(tracker.get("pkg", "").lower() in lowered or tracker.get("name", "").split()[0].lower() in lowered for tracker in session_trackers):
                continue
            for match in id_pattern.finditer(content):
                value = match.group(2)
                if value and not value.lower().startswith("@string/"):
                    rel = normalize_relative_path(os.path.relpath(fpath, tmpdir))
                    text_hits.append((rel, f"{match.group(1)}={value}"))

    added = set()
    for tracker in session_trackers:
        name = tracker.get("name", "")
        if name in added:
            continue
        added.add(name)
        tracker_key = name.split()[0].lower()
        relevant_hits = [
            hit for hit in text_hits
            if tracker_key in hit[0].lower() or tracker_key in hit[1].lower()
        ][:3] or text_hits[:3]
        evidence = [make_file_evidence(path, 0, snippet) for path, snippet in relevant_hits]
        description = f"{name} session-recording SDK is present. Session replay SDKs can capture screen content, taps, and sensitive user flows."
        if relevant_hits:
            description += " A hardcoded identifier or configuration value was also detected."
        results["findings"].append({
            "rule_id": "sdk_session_recording_present",
            "title": f"Session Recording SDK Present — {name}",
            "severity": "high",
            "category": "Third-Party SDKs",
            "description": description,
            "impact": "Session replay tooling materially increases privacy exposure and can capture sensitive in-app content if not tightly controlled.",
            "recommendation": "Review whether the SDK is acceptable for production, minimize capture scope, and move identifiers or configuration out of the client where possible.",
            "file_path": relevant_hits[0][0] if relevant_hits else "AndroidManifest.xml",
            "snippet": relevant_hits[0][1] if relevant_hits else "",
            "file_evidence": evidence,
            "files": [path for path, _ in relevant_hits],
            "file_count": len(relevant_hits),
            "cwe": "CWE-359",
            "masvs": "MASVS-PRIVACY-1",
            "owasp": "M6",
        })
        for path, snippet in relevant_hits:
            results["sdk_secrets"].append({
                "name": f"{name} Identifier",
                "category": "Privacy SDK",
                "severity": "high",
                "value": snippet.split("=", 1)[-1][:80],
                "source": path,
                "full_path": path,
                "description": f"Potential hardcoded {name} identifier detected.",
                "recommendation": "Review whether this SDK identifier should be exposed in the client build and limit capture scope.",
            })


# A behavior capability is only exercisable at runtime when the app actually holds
# the prerequisite permission. A code-only match with no permission is dead/framework
# capability, not a HIGH privacy finding — the app literally cannot use it. Values
# are the uses-permission(s); ANY one present satisfies the prerequisite.
_BEHAVIOR_PERMISSION_PREREQS = {
    "Audio Record":        ("android.permission.RECORD_AUDIO",),
    "GPS Location":        ("android.permission.ACCESS_FINE_LOCATION",
                            "android.permission.ACCESS_COARSE_LOCATION"),
    "Get SMS Messages":    ("android.permission.READ_SMS",
                            "android.permission.RECEIVE_SMS"),
    "Read/Write Contacts": ("android.permission.READ_CONTACTS",
                            "android.permission.WRITE_CONTACTS"),
    "Get Cell Information": ("android.permission.READ_PHONE_STATE",),
    "Get Subscriber ID":    ("android.permission.READ_PHONE_STATE",),
}
_ACCESSIBILITY_BIND_PERMISSION = "android.permission.BIND_ACCESSIBILITY_SERVICE"


def _behavior_prereq_met(category: str, results: dict) -> tuple[bool, str]:
    """Whether a behavior category's runtime prerequisite is actually declared.

    Held permissions come from results["permissions"]["all"] (the app's
    uses-permissions — NOT results["manifest_permissions"], which lists custom
    <permission> DECLARATIONS). Accessibility additionally requires a real bound
    <service>; the BIND_ACCESSIBILITY_SERVICE permission alone is not enough.

    Returns (met, reason) — reason is a human note used when the prerequisite is
    absent. Categories with no gated prerequisite always return met=True.
    """
    held = {p for p in results.get("permissions", {}).get("all", []) if p}

    if category == "Accessibility Service":
        services = results.get("attack_surface", {}).get("services", []) or []
        has_bound = any((s.get("permission") or "") == _ACCESSIBILITY_BIND_PERMISSION
                        for s in services)
        if has_bound:
            return True, ""
        return False, ("accessibility/semantics APIs are present in code but no <service> "
                       "declares android:permission=\"android.permission.BIND_ACCESSIBILITY_SERVICE\", "
                       "so no accessibility service is bound at runtime")

    reqs = _BEHAVIOR_PERMISSION_PREREQS.get(category)
    if not reqs:
        return True, ""
    if any(r in held for r in reqs):
        return True, ""
    pretty = " or ".join(r.split(".")[-1] for r in reqs)
    return False, (f"capability present in code but the app declares no {pretty} "
                   "permission, so it cannot be exercised at runtime")


def _build_behavior_findings(results: dict):
    api_results = results.get("android_api", {})
    api_evidence = results.get("android_api_evidence", {})
    behavior_entries = []
    seen_titles = {finding.get("title") for finding in results.get("findings", [])}

    def _is_binary(p):
        p = str(p or "").lower()
        return p.endswith((".dex", ".so", ".arsc", ".odex", ".vdex", ".oat"))

    # Ownership of a source FILE, via the shared ownership engine (cached). A behavior
    # sourced 100% from framework/library files (io.flutter / firebase / androidx /
    # play-core) is the engine's own primitive, not the app's — it must not read HIGH.
    from aegis.assessment import ownership as _own
    from aegis.assessment.findings.canonical import CanonicalFinding as _CF
    _own_ctx = _own.context_from_results(results)
    _own_engine = _own.get_engine()
    _owner_cache: dict[str, str] = {}

    def _owner_of(path: str) -> str:
        if path in _owner_cache:
            return _owner_cache[path]
        try:
            ot = _own_engine.classify(
                _CF(title="_behavior", file_path=path, platform="android"), _own_ctx).owner_type
        except Exception:
            ot = "Unknown"
        _owner_cache[path] = ot
        return ot

    def _is_library_file(path: str) -> bool:
        return _own.is_library_owner(_owner_of(path))

    # OS-command taint gate (reuse taint results — never re-scan): does a tainted
    # source reach an Execution/CMD sink in an APP-OWNED class? If not, an exec API in
    # the code is a capability (INFO), not a proven command-injection vulnerability.
    _app_exec_taint = any(
        isinstance(tf, dict)
        and str(tf.get("sink_cat")) in ("Execution", "CMD")
        and str(tf.get("owner_type")) == "Application"
        for tf in (results.get("taint_flows") or [])
    )

    for category, files in api_results.items():
        rule = BEHAVIOR_RULES.get(category)
        if not rule:
            continue
        source_files = [f for f in files if not _is_binary(f)]
        # Phase 6 Task 4: a behaviour finding MUST carry real proof — file, line
        # and code snippet. Evidence with a resolved line comes from
        # api_evidence; if none exists, the finding is dropped entirely.
        evidence = [e for e in api_evidence.get(category, [])
                    if e.get("path") and not _is_binary(e.get("path")) and e.get("line") and e.get("snippet")]

        # ── Ownership partition of the attributed files ───────────────────────
        app_owned_files = [f for f in source_files if not _is_library_file(f)]
        framework_only = bool(source_files) and not app_owned_files

        # ── Severity derivation (evidence-driven, never a bare constant) ──────
        # Permission/service gate: a privacy capability the app is not permissioned
        # to use (no RECORD_AUDIO, no bound accessibility service, …) is code-only.
        met, prereq_note = _behavior_prereq_met(category, results)
        severity = rule["severity"] if met else "info"
        notes = []
        if not met and prereq_note:
            notes.append(prereq_note)
        # 100% framework/library-owned → the platform engine's primitive, not the app's.
        if framework_only:
            severity = "info"
            notes.append("all attributed files are framework/library-owned (not application code)")
        # OS command execution with no tainted flow into an app-owned exec sink → capability.
        if category == "Execute OS Command" and not _app_exec_taint:
            severity = "info"
            notes.append("no tainted input reaches an OS-command sink in application code "
                         "(capability, not a proven command-injection vulnerability)")

        description = rule["description"]
        if notes:
            description = f"{description} Note: " + "; ".join(notes) + "."
        owner_scope = ("framework" if framework_only
                       else "application" if source_files and len(app_owned_files) == len(source_files)
                       else "mixed" if source_files else "unknown")

        behavior_entries.append({
            "category": category,
            "title": rule["title"],
            "severity": severity,
            "description": description,
            "files": source_files[:10],
            "file_count": len(source_files),
            "app_owned_files": app_owned_files[:10],
            "app_owned_file_count": len(app_owned_files),
            "framework_owned": framework_only,
            "owner_scope": owner_scope,
            "cwe": rule["cwe"],
            "masvs": rule["masvs"],
            "owasp": rule["owasp"],
            "prerequisite_met": met,
        })
        if rule["title"] in seen_titles:
            continue
        if not evidence:
            # No file+line+snippet proof -> do not generate the finding.
            continue
        primary = evidence[0]
        results["findings"].append({
            # Stable id per behaviour CATEGORY (the rule key), not its title.
            "rule_id": rule_slug("behavior", category),
            "title": rule["title"],
            "severity": severity,
            "category": "Behavior Analysis",
            "description": description,
            "impact": rule["impact"],
            "recommendation": rule["recommendation"],
            "cwe": rule["cwe"],
            "masvs": rule["masvs"],
            "owasp": rule["owasp"],
            "prerequisite_met": met,
            "framework_owned": framework_only,
            "owner_scope": owner_scope,
            "app_owned_files": app_owned_files[:10],
            "app_owned_file_count": len(app_owned_files),
            "file_path": primary["path"],
            "line": primary["line"],
            "snippet": primary["snippet"],
            "files": [e["path"] for e in evidence],
            "file_count": len(evidence),
            "file_evidence": [{"path": e["path"], "lines": [e["line"]], "snippet": e["snippet"]} for e in evidence],
        })
        seen_titles.add(rule["title"])
    results["behavior_analysis"] = behavior_entries


def _add_malware_permission_findings(results: dict):
    stats = results.get("malware_perms", {})
    malware = stats.get("malware_permissions", {})
    common = stats.get("common_malware_permissions", {})
    malware_count = malware.get("count", 0)
    common_count = common.get("count", 0)
    if not malware_count and not common_count:
        return
    severity = "high" if malware_count >= 12 else "medium" if malware_count >= 6 or common_count >= 10 else "low"
    results["findings"].append({
        "rule_id": "permissions_malware_overlap",
        "title": "Malware Permission Overlap Elevated",
        "severity": severity,
        "category": "Permissions",
        "description": f"The app requests {malware_count}/{malware.get('total', 0)} permissions seen in common Android malware sets and {common_count}/{common.get('total', 0)} permissions from broader abuse datasets.",
        "impact": "A high overlap does not prove malware, but it increases analyst focus on abuse potential and blast radius.",
        "recommendation": "Review whether all requested permissions are essential and remove non-core access from release builds.",
        "cwe": "CWE-250",
        "masvs": "MASVS-PLATFORM-1",
        "owasp": "M2",
    })


def _add_domain_intel_summary(results: dict):
    intel = results.get("domain_intel", [])
    risky = [item for item in intel if item.get("risk_score", 0) >= 20]
    if not risky:
        return
    results["findings"].append({
        "rule_id": "domain_intel_review_required",
        "title": "Domain Intelligence Review Required",
        "severity": "low" if len(risky) < 3 else "medium",
        "category": "Network Intelligence",
        "description": f"{len(risky)} discovered domains were enriched with suspicious or review-worthy indicators such as staging hosts, dynamic DNS, suspicious TLDs, or sanctioned geographies.",
        "recommendation": "Review the enriched domain list and validate whether non-production or high-risk infrastructure belongs in the shipped app.",
        "cwe": "CWE-200",
        "masvs": "MASVS-NETWORK-1",
        "owasp": "M5",
    })


def _add_exported_webview_attack_chain(results: dict):
    findings = results.get("findings", [])
    activities = [activity for activity in results.get("attack_surface", {}).get("activities", []) if activity.get("exported")]
    js_findings = [finding for finding in findings if "WebView JavaScript Enabled" in finding.get("title", "")]
    file_findings = [finding for finding in findings if "WebView File System Access Enabled" in finding.get("title", "")]
    if not activities or not js_findings or not file_findings:
        return

    candidate = next((
        activity for activity in activities
        if any(token in action.upper() for action in activity.get("actions", []) for token in ("OPEN_WEB_URL", "VIEW", "WEB"))
        or activity.get("browsable")
        or any(scheme in ("http", "https") for scheme in activity.get("schemes", []))
    ), None)
    if not candidate:
        return

    title = f"Exported Intent to JS-Enabled WebView Attack Chain — {candidate.get('short_name')}"
    if any(finding.get("title") == title for finding in findings):
        return

    evidence = []
    for finding in (js_findings[:1] + file_findings[:1]):
        evidence.extend(finding.get("file_evidence") or [make_file_evidence(finding.get("file_path", ""), finding.get("line", 0), finding.get("snippet", ""))])

    actions = ", ".join(candidate.get("actions", [])[:3]) or "intent launch"
    results["findings"].append({
        "rule_id": "chain_exported_intent_webview",
        "title": title,
        "severity": "high",
        "category": "Attack Surface",
        "description": f"Exported activity `{candidate.get('short_name')}` accepts externally triggerable intents ({actions}) and the app also enables JavaScript plus file access in WebView flows. This forms an open redirect or arbitrary URL loading chain into a high-risk WebView configuration.",
        "impact": "An attacker-controlled app can drive the exported flow into a JavaScript-enabled WebView and increase the likelihood of XSS, phishing, or local-file exposure.",
        "poc": f"adb shell am start -n {results.get('app_info', {}).get('package', '')}/{candidate.get('name')} --es url 'https://attacker.example'",
        "recommendation": "Gate exported URL-entry activities, validate allowed destinations, and disable JavaScript or file access unless strictly required.",
        "file_path": js_findings[0].get("file_path") or file_findings[0].get("file_path", ""),
        "snippet": js_findings[0].get("snippet") or file_findings[0].get("snippet", ""),
        "file_evidence": [entry for entry in evidence if entry.get("path")][:4],
        "files": list({entry.get("path") for entry in evidence if entry.get("path")}),
        "file_count": len({entry.get("path") for entry in evidence if entry.get("path")}),
        "cwe": "CWE-601",
        "masvs": "MASVS-PLATFORM-2",
        "owasp": "M1",
    })


def _enrich_findings_with_standards(results: dict):
    defaults = [
        (("Attack Surface", "Deeplinks"), ("CWE-926", "MASVS-PLATFORM-1", "M1")),
        (("WebView",), ("CWE-749", "MASVS-PLATFORM-2", "M1")),
        (("Permissions", "Behavior Analysis"), ("CWE-359", "MASVS-PRIVACY-1", "M2")),
        (("Network Security", "Network Intelligence"), ("CWE-319", "MASVS-NETWORK-1", "M5")),
        (("Third-Party SDKs",), ("CWE-1104", "MASVS-PLATFORM-3", "M9")),
        (("Binary Hardening", "Certificate"), ("CWE-693", "MASVS-CODE-4", "M7")),
        (("Configuration",), ("CWE-16", "MASVS-CODE-1", "M8")),
    ]
    for finding in results.get("findings", []):
        if finding.get("cwe") and finding.get("masvs") and finding.get("owasp"):
            continue
        category = finding.get("category", "")
        title = finding.get("title", "")
        for categories, mapping in defaults:
            if category in categories or any(token in title for token in categories):
                finding.setdefault("cwe", mapping[0])
                finding.setdefault("masvs", mapping[1])
                finding.setdefault("owasp", mapping[2])
                break


# ─── Framework detection ──────────────────────────────────────────────────────
def _detect_framework(tmpdir, results):
    files = set()
    for root, _, fnames in os.walk(tmpdir):
        for f in fnames:
            rel = normalize_relative_path(os.path.relpath(os.path.join(root, f), tmpdir))
            files.add(rel.replace("\\", "/"))

    framework_type = "native"
    details = []

    # React Native
    rn_bundle = next((f for f in files if "index.android.bundle" in f or
                      ("assets" in f and f.endswith(".bundle"))), None)
    if rn_bundle or any("libreactnativejni.so" in f for f in files):
        framework_type = "react_native"
        details.append("React Native detected via JS bundle / libreactnativejni.so")
        results["findings"].append({
            "rule_id":        "framework_react_native_detected",
            "title":          "React Native Framework Detected",
            "severity":       "info",
            "category":       "Framework",
            "description":    "App is built with React Native. JS bundle contains business logic, API keys, and endpoint URLs in a more accessible format than compiled Java.",
            "impact":         "JS bundles can be extracted and analyzed without decompilation, revealing secrets and API surface.",
            "recommendation": "Ensure no sensitive keys in JS bundle. Use Hermes bytecode (not plain JS). Consider JS bundle encryption for sensitive apps.",
        })

    # Flutter
    if any("libflutter.so" in f for f in files) or any("libapp.so" in f for f in files):
        framework_type = "flutter"
        details.append("Flutter detected via libflutter.so / libapp.so")
        results["findings"].append({
            "rule_id":        "framework_flutter_detected",
            "title":          "Flutter Framework Detected",
            "severity":       "info",
            "category":       "Framework",
            "description":    "App uses Flutter (Dart compiled to native). Standard SSL pinning bypass tools (Objection, reFlutter) may fail. "
                              "Custom Frida hooks targeting ADRP+ADD instruction sequences in libflutter.so are required.",
            "poc":            "# Auto-generate Frida hook with K!ll Fl!utter:\n# python3 killflutter.py <apk_path>\n\n# Manual offset scan:\nreadelf -d libflutter.so | grep -i ssl",
            "recommendation": "N/A — informational framework note for analyst.",
        })

    # Xamarin
    if any("assemblies/" in f and f.endswith(".dll") for f in files):
        framework_type = "xamarin"
        details.append("Xamarin detected via .NET assemblies")
        results["findings"].append({
            "rule_id":        "framework_xamarin_detected",
            "title":          "Xamarin/.NET Framework Detected",
            "severity":       "info",
            "category":       "Framework",
            "description":    "App uses Xamarin (.NET). DLL assemblies can be extracted and decompiled with ILSpy/dnSpy for full source access.",
            "poc":            "# Extract DLLs:\nunzip app.apk assemblies/ -d extracted/\n# Decompile:\n# Open .dll files in ILSpy or dnSpy",
            "recommendation": "Enable Dotfuscator or equivalent obfuscation for Xamarin release builds.",
        })

    # Cordova/Ionic
    if any("assets/www/index.html" in f or "assets/www/cordova.js" in f for f in files):
        framework_type = "cordova"
        details.append("Cordova/Ionic detected via assets/www/")
        results["findings"].append({
            "rule_id":        "framework_cordova_detected",
            "title":          "Cordova/Ionic Hybrid Framework Detected",
            "severity":       "medium",
            "category":       "Framework",
            "description":    "App is built with Cordova/Ionic. Full HTML/JS source is accessible in assets/www/. Business logic, API keys, and endpoints are trivially readable.",
            "poc":            "unzip app.apk assets/www/ -d extracted/\nls extracted/assets/www/",
            "recommendation": "Minify and obfuscate JS. Move all sensitive logic server-side. Never store credentials in JS.",
        })

    results["framework"] = {"type": framework_type, "details": details}


# ─── Network Security Config ──────────────────────────────────────────────────
def _parse_nsc_trust_anchors(elem) -> dict:
    """Parse <trust-anchors> element into structured dict."""
    anchors = {"system": False, "user": False, "custom_certs": []}
    for cert in elem.findall("certificates"):
        src = cert.get("src", "")
        overridePins = cert.get("overridePins", "false").lower() == "true"
        if src == "system":
            anchors["system"] = True
        elif src == "user":
            anchors["user"] = True
        elif src:
            anchors["custom_certs"].append({"src": src, "overridePins": overridePins})
    return anchors


def _parse_nsc_pin_set(elem) -> dict:
    """Parse <pin-set> into structured dict."""
    expiration = elem.get("expiration", "")
    pins = []
    for pin in elem.findall("pin"):
        pins.append({"digest": pin.get("digest", "SHA-256"), "value": (pin.text or "").strip()})
    return {"expiration": expiration, "pins": pins}


def _nsc_bool(elem, attr: str, default: bool) -> bool:
    val = elem.get(attr, "")
    if val.lower() == "true":
        return True
    if val.lower() == "false":
        return False
    return default


def _analyze_network_security_config(tmpdir, results):
    from aegis.static.android.nsc import parse
    network_config = parse(tmpdir, results)
    if not network_config.get("present"):
        decoded = (results.get("decompile_info") or {}).get("apktool_dir")
        if decoded and os.path.isdir(decoded):
            decoded_config = parse(decoded, results)
            if decoded_config.get("present"):
                network_config = decoded_config
    results["network_config"] = network_config
    if not network_config.get("present"):
        return
    summary = network_config["summary"]
    base_config = network_config["base_config"]
    debug_overrides = network_config["debug_overrides"]
    domain_configs = network_config["domain_configs"]
    has_pinning = summary["pinning_configured"]
    user_ca_trusted = summary["user_ca_trusted"]
    cleartext_global = summary["cleartext_global"]
    cleartext_domains = [d for d in domain_configs if d.get("cleartextTrafficPermitted") is True]
    pin_override = summary["pin_override"]

    # ── Generate findings ─────────────────────────────────────────────────────
    finding_start = len(results["findings"])

    # 1. Global cleartext
    if cleartext_global:
        results["findings"].append({
            "rule_id":        "nsc_global_cleartext",
            "title":          "Network Security Config — Global Cleartext HTTP Permitted",
            "severity":       "high",
            "category":       "Network Security",
            "description":    "The base network policy permits cleartext traffic. Domain-specific policies can override this default.",
            "impact":         "Login credentials, session tokens, and user data can be captured by anyone on the same network.",
            "poc":            "# Run mitmproxy or Burp on same network — HTTP traffic appears in cleartext",
            "recommendation": "Set cleartextTrafficPermitted=\"false\" in base-config. Migrate all endpoints to HTTPS.",
            "masvs":          "MASVS-NETWORK-1",
            "owasp":          "M5",
        })

    # 2. Per-domain cleartext
    for dc in cleartext_domains:
        domains_str = ", ".join(dc["domains"][:3])
        results["findings"].append({
            "rule_id":        "nsc_domain_cleartext",
            "title":          f"Cleartext HTTP Permitted for Domain(s): {domains_str}",
            "severity":       "medium",
            "category":       "Network Security",
            "description":    f"domain-config explicitly permits cleartext HTTP for: {', '.join(dc['domains'])}. Traffic to these domains is unencrypted.",
            "recommendation": "Remove cleartextTrafficPermitted=\"true\" from domain-config or migrate to HTTPS.",
            "masvs":          "MASVS-NETWORK-1",
            "owasp":          "M5",
        })

    # 3. User CA trust
    if user_ca_trusted:
        results["findings"].append({
            "rule_id":        "nsc_user_ca_trusted",
            "title":          "User-Installed CA Certificates Trusted",
            "severity":       "high",
            "category":       "Network Security",
            "description":    "network_security_config trusts user-installed CA certificates. This allows trivial TLS interception: install a proxy CA cert (Burp, mitmproxy) and all HTTPS traffic is readable.",
            "impact":         "Any attacker with physical access or social engineering can install a CA cert and intercept all app traffic.",
            "poc":            "1. Install Burp Suite CA cert on device (Settings > Security > Install certificate)\n2. All HTTPS traffic visible in Burp with no SSL errors",
            "recommendation": "Remove <certificates src=\"user\"/> from all non-debug trust-anchors.",
            "masvs":          "MASVS-NETWORK-1",
            "owasp":          "M5",
        })

    # 4. Pin override in debug config (leak risk)
    if pin_override:
        results["findings"].append({
            "rule_id":        "nsc_pin_override_debug",
            "title":          "Certificate Pinning Override in Debug Config",
            "severity":       "medium",
            "category":       "Network Security",
            "description":    "Debug-only trust anchors bypass pins in this debuggable build. Non-debuggable releases ignore debug-overrides.",
            "recommendation": "Verify debug-overrides is excluded from release builds. Use build flavors to strip debug NSC in production.",
            "masvs":          "MASVS-NETWORK-2",
            "owasp":          "M5",
        })

    # 5. No pinning configured at all
    if not has_pinning:
        results["findings"].append({
            "rule_id":        "nsc_no_pinning",
            "title":          "No Certificate Pinning Configured",
            "severity":       "medium",
            "category":       "Network Security",
            "description":    "No NSC pin-set observed. Review first-party endpoints and alternative code/native pinning before concluding pinning is absent.",
            "recommendation": "Add <pin-set> to your domain-config with your server certificate's public key hash. Include a backup pin.",
            "masvs":          "MASVS-NETWORK-2",
            "owasp":          "M5",
        })
    else:
        # 6. Pinning configured — check for expired or missing backup pins
        from datetime import datetime as _dt
        for dc in domain_configs:
            pin_set = dc.get("pin_set")
            if not pin_set:
                continue
            domains_str = ", ".join(dc["domains"][:2])

            # Expiry check
            exp = pin_set.get("expiration", "")
            if exp:
                try:
                    exp_date = _dt.strptime(exp, "%Y-%m-%d")
                    if pin_set.get("pins") and exp_date.date() <= _dt.utcnow().date():
                        results["findings"].append({
                            "rule_id":        "nsc_expired_pin",
                            "title":          f"Expired Certificate Pin — {domains_str}",
                            "severity":       "high",
                            "category":       "Network Security",
                            "description":    f"Pin-set for {domains_str} expired on {exp}. Pinning is no longer enforced after expiration; connections fall back to configured trust anchors. Confirm use of the affected first-party domains.",
                            "recommendation": f"Rotate pin-set expiration date and update pins for {domains_str}.",
                            "masvs":          "MASVS-NETWORK-2",
                            "owasp":          "M5",
                        })
                except ValueError:
                    pass

            pin_count = len(pin_set.get("pins", []))
            if pin_count == 1:
                results["findings"].append({
                    "rule_id":        "nsc_no_backup_pin",
                    "title":          f"Certificate Pinning — No Backup Pin for {domains_str}",
                    "severity":       "low",
                    "category":       "Network Security",
                    "description":    f"Only one pin defined for {domains_str}. If the pinned certificate is rotated without updating the app, all connections will fail.",
                    "recommendation": "Always define at least two pins: the current cert and one backup (next rotation cert or CA pin).",
                    "masvs":          "MASVS-NETWORK-2",
                    "owasp":          "M5",
                })
            elif pin_count > 1 and pin_set.get("expired") is False:
                # Positive observation, not a complete endpoint evaluation
                results["findings"].append({
                    "rule_id":        "nsc_pinning_configured",
                    "title":          f"Certificate Pinning Configured — {domains_str}",
                    "severity":       "info",
                    "category":       "Network Security",
                    "description":    f"Certificate pinning is configured for {domains_str} with {len(pin_set['pins'])} pin(s). This significantly raises the bar for MitM attacks.",
                })


    for finding in results["findings"][finding_start:]:
        finding["file_path"] = network_config["file"]
        finding["file_evidence"] = [{"path": network_config["file"], "lines": [], "snippet": ""}]
        finding["snippet"] = network_config.get("xml") or ""
        if finding["rule_id"] == "nsc_global_cleartext":
            decoded = (results.get("decompile_info") or {}).get("apktool_dir")
            for directory in filter(None, (decoded, tmpdir)):
                try:
                    xml = (Path(directory) / network_config["file"]).read_text(encoding="utf-8-sig")
                    base = ET.fromstring(xml).find("base-config")
                except (OSError, UnicodeError, ET.ParseError):
                    continue
                if base is None or base.get("cleartextTrafficPermitted") != "true":
                    continue
                lines = [(index, line.strip()) for index, line in enumerate(xml.splitlines(), 1)
                         if re.fullmatch(r'<base-config\s+[^<>]*cleartextTrafficPermitted\s*=\s*["\']true["\'][^<>]*>', line.strip())]
                if len(lines) == 1:
                    line, snippet = lines[0]
                    finding.update(line=line, snippet=snippet, file_evidence=[{
                        "path": network_config["file"], "lines": [line], "snippet": snippet,
                    }])
                    break


# React Native bundle analysis is handled by the first-class `react_native_analyzer`
# sub-analyzer (Phase 2.2), gated on `framework == "react_native"` above — it replaces
# the former inline `_analyze_rn_bundle`. Generic JS dangerous-sink detection + bundle
# inventory remain in `js_bundle_analyzer` (which runs for every app).


# ─── DEX string scanning ──────────────────────────────────────────────────────
def _scan_dex_strings(tmpdir, results):
    dex_files = []
    for root, _, files in os.walk(tmpdir):
        for f in files:
            if f.endswith(".dex"):
                dex_files.append(os.path.join(root, f))

    seen = {f"{s['name']}:{s['value']}" for s in results["secrets"]}

    for dex_path in dex_files:
        try:
            with open(dex_path, "rb") as f:
                raw = f.read()
            # Extract printable strings
            text = printable_text(raw)
            for s in scan_text_for_secrets(text, relativize_path(dex_path, tmpdir)):
                key = f"{s['name']}:{s['value']}"
                if key not in seen:
                    seen.add(key)
                    results["secrets"].append(s)
        except Exception:
            continue


# ─── Endpoint extraction ──────────────────────────────────────────────────────
def _extract_endpoints(tmpdir, results, extra_dirs=None, *, corpus: SourceCorpus = None):
    # Phase 2.5.6: broad, multi-source extraction (Java/Kotlin/Smali/Dart/TS/HTML/
    # config + ws/wss/ftp + custom-scheme deep links) via
    # endpoint_intel. Replaces the previous narrow http(s)-only resource scan.
    from aegis.static.network import endpoint_intel
    results["endpoints"] = endpoint_intel.extract_endpoints(
        tmpdir, extra_dirs, corpus=corpus or SourceCorpus(), results=results)


# ─── APK Protection Checks ────────────────────────────────────────────────────
def _check_apk_protections(tmpdir, results):
    # Check for obfuscation (presence of short class names in smali/dex)
    # Heuristic: count very short filenames in extracted dex
    short_names = 0
    total = 0
    for root, _, files in os.walk(tmpdir):
        for f in files:
            if f.endswith(".dex"):
                total += 1

    if total == 0:
        pass  # no dex to analyze


# ─── Helpers ─────────────────────────────────────────────────────────────────
def _meta_finding(msg: str) -> dict:
    return {
        "rule_id":     "analysis_note",
        "title":       "Analysis Note",
        "severity":    "info",
        "category":    "Meta",
        "description": msg,
    }








def _reshape_native_secrets(hits: list) -> list:
    """Reshape raw evidence-scanner hits into native secret dicts.

    Dedup key is (name, value[:80]) so two different rules matching the same
    string value are NOT collapsed — they surface as distinct findings with
    different names and recommendations.
    """
    findings = []
    seen: set[tuple[str, str]] = set()
    for finding in hits or []:
        name = finding.get("name") or finding.get("title", "")
        val  = finding.get("value", "")
        key  = (name, val[:80])
        if not val or key in seen:
            continue
        seen.add(key)
        findings.append({
            "name":           name,
            "category":       finding["category"],
            "severity":       finding["severity"],
            "value":          val,
            "source":         os.path.basename(finding.get("file_path", "")),
            "full_path":      finding.get("file_path", ""),
            "line":           finding.get("line", 0),
            "snippet":        finding.get("snippet", ""),
            "code_context":   finding.get("code_context", ""),
            "description":    finding["description"],
            "recommendation": finding["recommendation"],
            "confidence":     finding.get("confidence", 70),
            "cwe":            finding.get("cwe", ""),
            "masvs":          finding.get("masvs", ""),
            "owasp":          finding.get("owasp", ""),
        })
    return findings


def _scan_precise_source_secrets(results: dict, source_dirs: list[str], *, corpus: SourceCorpus = None) -> None:
    """Single combined walk (Aegis Droid Native + APKLeaks) over JADX/apktool dirs.

    Phase 1.9: ONE filesystem traversal applies the unified catalog
    (``secret_catalog.combined()``). Native hits become ``results["secrets"]``
    exactly as before (same reshape + dedup); APKLeaks hits are fused into
    secrets / findings / endpoints with source attribution + cross-source merge.
    Eliminates the separate APKLeaks walk that previously re-traversed the tree.
    """
    from aegis.static.sources.evidence_scanner import scan_directory_for_secrets as ev_secrets
    from aegis.static.secrets import secret_catalog
    from aegis.static.secrets.sources import routing; from aegis.static.secrets.sources import fusion

    # Collect the resource-ID constant classes skipped during the secret walk so
    # evidence selection / chains can exclude them as proof locations too.
    res_id_sink: set = set()
    hits = ev_secrets("", source_dirs, patterns=secret_catalog.combined(),
                      corpus=corpus or SourceCorpus(), resource_id_sink=res_id_sink)
    if res_id_sink:
        existing = set(results.get("resource_id_classes") or [])
        results["resource_id_classes"] = sorted(existing | res_id_sink)
    native_hits, apk = routing.extract_apkleaks(hits)
    results["secrets"] = _reshape_native_secrets(native_hits)
    fusion.merge_secret_streams(results, apk.secrets)
    fusion.merge_finding_streams(results, apk.findings, platform="android")
    fusion.merge_endpoint_streams(results, apk.endpoints)


def _persist_extraction(tmpdir: str, scan_id: str):
    """
    Copy source files from the APK ZIP extraction into the persistent scan
    directory so the code viewer can access smali/xml/dex-string files even
    without jadx. Dispatches to the shared `scan_storage.persist_tree` helper
    which uses a much higher file cap and broader extension set than the old
    implementation (old cap: 2000 files / 500 KB and ~16 exts; see bug report).
    """
    return scan_storage.persist_tree(
        tmpdir, scan_id, "apk_extract",
        extra_binary_dump=True,   # also dump .dex / .so printable strings
    )


def _persist_decoded_manifest(scan_id: str, results: dict):
    """Persist a decoded, human-readable AndroidManifest.xml for the viewer.

    The manifest extracted straight from the APK (apk_extract/AndroidManifest.xml)
    is compiled AXML — it renders as a "compiled binary" card in the source
    viewer. apktool decodes a readable manifest under apktool/, but it can fail
    or time out. When it does, we fall back to the androguard-reconstructed
    manifest captured during parsing and write it to apktool/AndroidManifest.xml
    (the canonical decoded location the resolver prefers). A real apktool decode
    is higher fidelity, so we never overwrite one.
    """
    manifest_xml = (results.get("manifest_xml") or "").strip()
    if not manifest_xml:
        return
    try:
        dest = scan_storage.scan_root(scan_id) / "apktool" / "AndroidManifest.xml"
        if dest.exists():
            return  # apktool already produced a decoded manifest — keep it.
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(manifest_xml, encoding="utf-8", errors="replace")
    except Exception:
        pass


def _persist_decoded_resource_strings(scan_id: str, apk) -> str | None:
    """Decode resources.arsc string values to a scannable apktool/res/values/strings.xml.

    Why this exists: the AWS Cognito Identity Pool id (and most Android string-resource
    secrets — Firebase/API config, etc.) live only inside the compiled ``resources.arsc``.
    Aegis Droid's secret walk scans the jadx + apktool trees, but jadx is invoked with
    ``--no-res`` and apktool's resource decoder can throw on some APKs (it does on
    InsecureShop) — so no ``strings.xml`` is produced and the value is never matched.
    MobSF finds it because it reads ``resources.arsc`` directly via androguard's
    ``ARSCParser``; we do the same, reusing the already-loaded APK object, and write the
    reconstructed ``<string name=…>…</string>`` table to the canonical decoded location
    the unified walk already scans. This is a FALLBACK only — if a real apktool decode
    already produced strings.xml we never overwrite it, and there is no second matcher:
    the value flows through the one ``secret_catalog.combined()`` walk like any other.

    Returns the apktool root dir (so the caller can ensure it is scanned) or ``None``.
    """
    if apk is None:
        return None
    try:
        dest = scan_storage.scan_root(scan_id) / "apktool" / "res" / "values" / "strings.xml"
        apktool_root = str(scan_storage.scan_root(scan_id) / "apktool")
        if dest.exists():
            return apktool_root  # a real apktool decode already wrote it — keep it.
        arsc = apk.get_android_resources()
        if arsc is None:
            return None
        xml = arsc.get_strings_resources()
        if isinstance(xml, bytes):
            xml = xml.decode("utf-8", "replace")
        if not xml or "<string" not in xml:
            return None
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(xml, encoding="utf-8", errors="replace")
        return apktool_root
    except Exception:
        log.exception(f"[{scan_id}] resources.arsc string reconstruction failed")
        return None


def _extract_strings_for_viewer(data: bytes, min_len: int = 6) -> str:
    """Extract printable strings from binary for code viewer display."""
    result, current = [], []
    for byte in data:
        if 32 <= byte < 127:
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                result.append("".join(current))
            current = []
    if len(current) >= min_len:
        result.append("".join(current))
    header = f"// Extracted strings from binary file\n// {len(result)} strings found\n// jadx/apktool not available — showing raw string extraction\n\n"
    return header + "\n".join(result)



def _annotate_component_findings(full_name, pkg, results, _component_finding_start):
    if full_name and "." in full_name:
        from aegis.assessment import ownership as _ownership
        _own = _ownership.classify_component_class(full_name, platform="android")
        _is_lib = _ownership.is_library_owner(_own.owner_type)
        _own_label = finding_model.classify_ownership_label(full_name, pkg)
        for f in results["findings"][_component_finding_start:]:
            f.setdefault("file_path", full_name)
            f.setdefault("component", full_name)
            f.setdefault("owner_type", _own.owner_type)
            if _own.owner_name:
                f.setdefault("owner_name", _own.owner_name)
            f.setdefault("ownership_label", _own_label)
            # A manifest-declared exposure is the APP's responsibility even when the
            # implementing class is library code — but only claim that for app / unknown
            # code. A RECOGNIZED library/framework/SDK component (androidx, Firebase,
            # Flutter, …) is the library vendor's surface, not a high-risk app finding:
            # leave it library-owned so the 5.6a demotion path can hide it as library
            # noise unless it carries app-owned reachability. View Code still opens the
            # impl class either way.
            if not _is_lib:
                f["app_owned_exposure"] = True


def _process_component(elem, comp_type, pkg, results):
    return _manifest_components._process_component(elem, comp_type, pkg, results, annotate=_annotate_component_findings)


def _analyze_components(apk, tmpdir, results):
    return _manifest_components._analyze_components(apk, tmpdir, results, annotate=_annotate_component_findings)
