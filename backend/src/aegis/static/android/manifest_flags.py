"""Manifest application-flag checks, independent of later analysis engines."""
from aegis.static.android.android_namespace import ns


def _check_app_flags(app_elem, results):
    def attr(name): return app_elem.get(ns(name)) or app_elem.get(name)

    debuggable = attr("debuggable")
    manifest_security = results.setdefault("manifest_security", {})
    if debuggable and debuggable.lower() in ("true", "1"):
        manifest_security["debuggable"] = {
            "value": "true",
            "state": "true",
            "status": "True (Vulnerable)",
            "severity": "high",
            "reason": "android:debuggable is explicitly enabled and exposes the process to ADB debugging.",
        }
        results["findings"].append({
            "rule_id":        "manifest_debuggable",
            "title":          "Application is Debuggable",
            "severity":       "high",
            "category":       "Binary Hardening",
            "description":    "android:debuggable=\"true\" is set. Any user with ADB access can attach a debugger, dump memory, extract data, and bypass certificate pinning.",
            "impact":         "Full application memory accessible via ADB. SSL pinning trivially bypassed.",
            "poc":            "adb shell run-as <package> ls /data/data/<package>/\nadb jdwp  # list debuggable processes",
            "recommendation": "Remove android:debuggable or ensure it is false. Never ship debug builds to production.",
            "cwe":            "CWE-489",
            "masvs":          "MASVS-RESILIENCE-4",
            "owasp":          "M8",
            "manifest_evidence_spec": {"attr": "debuggable", "value": "true", "anchor": "application"},
        })
    elif debuggable and debuggable.lower() in ("false", "0"):
        manifest_security["debuggable"] = {
            "value": "false",
            "state": "false",
            "status": "False (Secure)",
            "severity": "info",
            "reason": "android:debuggable is explicitly disabled in the manifest.",
        }
    else:
        # android:debuggable is ABSENT. It defaults to false for every build —
        # absent == the secure default, NOT an unknown/at-risk state. Treat it as
        # false everywhere downstream (no "missing" state, no finding, no chain).
        manifest_security["debuggable"] = {
            "value": "absent",
            "state": "false",
            "status": "Not Debuggable (default)",
            "severity": "info",
            "reason": "android:debuggable is absent; it defaults to false. App is not debuggable.",
        }

    allow_backup = attr("allowBackup")
    if allow_backup is None or allow_backup.lower() in ("true", "1"):
        # Explicit allowBackup="true" matches the attribute line; an unset flag
        # (defaults to true) anchors to the <application> element it pertains to.
        _backup_spec = ({"attr": "allowBackup", "value": "true", "anchor": "application"}
                        if allow_backup is not None else {"anchor": "application"})
        results["findings"].append({
            "rule_id":        "manifest_allow_backup",
            "title":          "Backup Enabled — Data Extraction Risk",
            "severity":       "medium",
            "category":       "Data Storage",
            "description":    "android:allowBackup is true (or unset, which defaults to true before API 31). App data can be extracted via ADB without root.",
            "impact":         "Credentials, tokens, and local databases extractable without rooting the device.",
            "poc":            "adb backup -f backup.ab -noapk <package>\ndd if=backup.ab bs=24 skip=1 | python3 -c \"import zlib,sys; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))\" | tar xvf -",
            "recommendation": "Set android:allowBackup=\"false\" or configure android:fullBackupContent with exclusion rules for sensitive files.",
            "manifest_evidence_spec": _backup_spec,
        })

    cleartext = attr("usesCleartextTraffic")
    if cleartext and cleartext.lower() in ("true", "1"):
        results["findings"].append({
            "rule_id":        "manifest_cleartext_traffic",
            "title":          "Cleartext HTTP Traffic Permitted",
            "severity":       "high",
            "category":       "Network Security",
            "description":    "android:usesCleartextTraffic=\"true\" allows the app to communicate over unencrypted HTTP. This enables trivial MitM attacks on the same network.",
            "impact":         "All HTTP traffic is in cleartext — credentials, tokens, and PII exposed to network observers.",
            "poc":            "# Set up MitM proxy on same network\n# All http:// traffic will be readable in plaintext",
            "recommendation": "Remove usesCleartextTraffic or set to false. Migrate all endpoints to HTTPS.",
            "manifest_evidence_spec": {"attr": "usesCleartextTraffic", "value": "true", "anchor": "application"},
        })

    test_only = attr("testOnly")
    if test_only and test_only.lower() in ("true", "1"):
        results["findings"].append({
            "rule_id":        "manifest_test_only",
            "title":          "Test-Only Build in Production",
            "severity":       "high",
            "category":       "Binary Hardening",
            "description":    "android:testOnly=\"true\" detected. This is a test build that should never reach end users.",
            "impact":         "Test builds may have reduced security controls, debug endpoints, and verbose logging.",
            "recommendation": "Remove testOnly flag. Ensure production release builds are properly configured.",
            "manifest_evidence_spec": {"attr": "testOnly", "value": "true", "anchor": "application"},
        })
