"""Manifest component inventory and checks, independent of later engines."""
from aegis.static.android.android_namespace import ns
from aegis.static.android.manifest_permissions import DANGEROUS_PERMISSIONS; from aegis.static.android.manifest_permissions import is_signature_or_system_permission

def _analyze_components(apk, tmpdir, results, *, annotate=None):
    try:
        manifest = apk.get_android_manifest_xml()
    except Exception:
        return

    app_elem = manifest.find("application")
    if app_elem is None:
        return

    pkg = results["app_info"].get("package", "")

    for comp_type in ["activity", "service", "receiver", "provider"]:
        for elem in app_elem.iter(comp_type):
            _process_component(elem, comp_type, pkg, results, annotate=annotate)

    # RUN 32 — StrandHogg 2.0 is a WHOLE-APP posture (targetSdk-gated), so it runs
    # once here over the collected activities rather than per component.
    _detect_strandhogg2(results)

_STRANDHOGG2_FIXED_SDK = 29

_STRANDHOGG2_SENSITIVE = ("login", "auth", "payment", "transfer", "pin")

def _sdk_int(value) -> int | None:
    """Parse a target/min SDK value to int; None when unknown ('?', '', non-numeric)."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None

def _detect_strandhogg2(results: dict) -> None:
    """Emit ONE grouped StrandHogg 2.0 finding when targetSdk < 29 and exported
    activities exist. Conservative gate: an unknown targetSdk never fires (absence of
    evidence, not evidence of vulnerability)."""
    target_sdk = _sdk_int(results.get("app_info", {}).get("target_sdk"))
    if target_sdk is None or target_sdk >= _STRANDHOGG2_FIXED_SDK:
        return  # patched platform, or targetSdk unknown → do not claim vulnerability

    activities = results.get("attack_surface", {}).get("activities", []) or []
    rows: list[dict] = []
    for a in activities:
        if not a.get("exported"):
            continue
        short = a.get("short_name") or (a.get("name") or "").split(".")[-1]
        is_launcher = bool(a.get("is_launcher"))
        matched = [kw for kw in _STRANDHOGG2_SENSITIVE if kw in short.lower()]
        sensitive = bool(matched)
        sev = "high" if (sensitive or is_launcher) else "medium"
        if is_launcher:
            reason = "launcher/main activity — the app's front door and a prime overlay target"
        elif sensitive:
            reason = f"security-sensitive flow (name matches '{matched[0]}')"
        else:
            reason = "exported activity"
        rows.append({"name": a.get("name") or short, "short_name": short,
                     "severity": sev, "reason": reason,
                     "launcher": is_launcher, "sensitive": sensitive})

    if not rows:
        return

    overall = "high" if any(r["severity"] == "high" for r in rows) else "medium"
    high_names = [r["short_name"] for r in rows if r["severity"] == "high"]
    n = len(rows)
    row_lines = "\n".join(
        f"  • {r['short_name']} — {r['severity'].upper()} ({r['reason']})" for r in rows)
    description = (
        f"The app targets API {target_sdk} (< {_STRANDHOGG2_FIXED_SDK}), so it is exposed to "
        f"StrandHogg 2.0 (CVE-2020-0096). On targetSdk < {_STRANDHOGG2_FIXED_SDK} a malicious "
        "app can hijack the task and overlay ANY exported activity — no risky launchMode or "
        "taskAffinity is required (unlike StrandHogg 1.0). "
        f"{n} exported activit{'y is' if n == 1 else 'ies are'} affected:\n{row_lines}")

    results["findings"].append({
        "rule_id":        "manifest_strandhogg2",
        "title":          "StrandHogg 2.0 Task Hijacking (targetSdk < 29)",
        "severity":       overall,
        "category":       "Attack Surface",
        "description":    description,
        "impact":         ("Task-injection overlay lets an attacker present a spoofed screen over a "
                           "real activity to phish credentials, capture input, or hijack the UI flow "
                           + (f"(highest risk on the sensitive/front-door activit"
                              f"{'y' if len(high_names) == 1 else 'ies'} {', '.join(high_names)})."
                              if high_names else "of any exported activity.")),
        "recommendation": (f"Set android:targetSdkVersion to {_STRANDHOGG2_FIXED_SDK} or higher — the "
                           "platform-level StrandHogg 2.0 mitigation. Additionally set "
                           'android:exported="false" on activities that do not need external launch.'),
        "cwe":            "CWE-926",
        "masvs":          "MASVS-PLATFORM-1",
        "owasp":          "M4",
        "cve":            "CVE-2020-0096",
        "target_sdk":     target_sdk,
        "strandhogg2_activities": rows,
        # Anchor evidence on the ROOT CAUSE — the targetSdkVersion line — so View Code opens
        # the exact attribute the remediation changes. Must resolve or the finding is dropped.
        "manifest_evidence_spec": {"attr": "targetSdkVersion", "value": str(target_sdk)},
    })

_PERM_STRENGTH = {
    "signature": 3, "signatureorsystem": 3, "signature|privileged": 3,
    "privileged": 3, "system": 3, "internal": 3, "development": 3,
    "dangerous": 2, "normal": 1, "unknown": 0, "none": 0, "": 0,
}

def _perm_strength(level: str) -> int:
    lvl = str(level or "").lower()
    if lvl in _PERM_STRENGTH:
        return _PERM_STRENGTH[lvl]
    # Composite protectionLevels ("signature|privileged") — strongest token wins.
    return max((_PERM_STRENGTH.get(tok, 0) for tok in lvl.split("|")), default=0)

def _exported_severity(comp_type, short_name, browsable, schemes, deeplinks, actions):
    """Phase 6 Task 3 — contextual exploitability severity for exported components.

    Severity reflects reachable impact, not a flat "medium": a plain exported
    AboutUsActivity is LOW; one that accepts URLs/deeplinks or is named for a
    sensitive flow is HIGH; receivers wired to sensitive system actions are
    HIGH; providers are handled separately (always high)."""
    name = (short_name or "").lower()
    acts = " ".join(actions or []).lower()
    url_like = bool(browsable) or any(s in ("http", "https") for s in (schemes or [])) or bool(deeplinks)
    sensitive_name = any(k in name for k in (
        "login", "auth", "pay", "transfer", "account", "admin", "webview",
        "deeplink", "url", "browser", "sync", "upload", "download", "export",
        "reset", "token", "oauth", "file", "share", "import",
    ))
    if comp_type == "activity":
        if url_like or sensitive_name:
            return "high"
        return "medium" if actions else "low"
    if comp_type == "service":
        return "high" if sensitive_name else "medium"
    if comp_type == "receiver":
        sensitive_action = any(k in acts for k in (
            "boot_completed", "sms", "telephony", "push", "gcm", "fcm",
            "package_added", "package_removed", "connectivity", "device_admin",
            "new_outgoing_call", "user_present",
        ))
        if sensitive_action or sensitive_name:
            return "high"
        return "medium" if actions else "low"
    return "medium"

def _process_component(elem, comp_type, pkg, results, *, annotate=None):
    def attr(name): return elem.get(ns(name)) or elem.get(name)

    raw_name = attr("name") or ""
    full_name = raw_name if raw_name.startswith(pkg) else (pkg + raw_name if raw_name.startswith(".") else raw_name)
    short_name = raw_name.split(".")[-1] if "." in raw_name else raw_name

    exported_val = attr("exported")
    permission   = attr("permission")
    read_perm    = attr("readPermission")
    write_perm   = attr("writePermission")
    authority    = attr("authorities") or ""
    permission_level = _permission_protection_level(permission, results)

    # Determine if exported
    intent_filters = list(elem.iter("intent-filter"))
    has_filter = len(intent_filters) > 0

    if exported_val is not None:
        is_exported = exported_val.lower() in ("true", "1")
    elif comp_type == "provider":
        # API 17+ runtime baseline. Keep missing SDK information unresolved.
        target = _sdk_int(results.get("app_info", {}).get("target_sdk"))
        is_exported = target < 17 if target is not None else None
    else:
        # Default: exported if has intent-filter (pre-API31 behavior)
        is_exported = has_filter

    # Collect intent filters
    actions   = []
    schemes   = []
    hosts     = []
    deeplinks = []
    deep_links: list[dict] = []   # structured per-<data>: scheme→host→path + badges
    browsable = False
    is_launcher = False

    for intent_filter in intent_filters:
        # BROWSABLE / autoVerify are per intent-filter and apply to every <data> in it.
        if_browsable = False
        auto_verify = str(intent_filter.get(ns("autoVerify"))
                          or intent_filter.get("autoVerify") or "").lower() in ("true", "1")
        for action in intent_filter.iter("action"):
            name = action.get(ns("name")) or action.get("name") or ""
            if name: actions.append(name)
        for category in intent_filter.iter("category"):
            cat = category.get(ns("name")) or ""
            if "BROWSABLE" in cat: browsable = True; if_browsable = True
            if "LAUNCHER" in cat: is_launcher = True
        for data in intent_filter.iter("data"):
            scheme = data.get(ns("scheme")) or ""
            host   = data.get(ns("host"))   or ""
            port   = data.get(ns("port"))   or ""
            # Keep the path KIND distinct (path / pathPrefix / pathPattern) — a
            # pathPattern is a broader match than an exact path.
            if data.get(ns("path")):
                p, p_kind = data.get(ns("path")), "path"
            elif data.get(ns("pathPrefix")):
                p, p_kind = data.get(ns("pathPrefix")), "pathPrefix"
            elif data.get(ns("pathPattern")):
                p, p_kind = data.get(ns("pathPattern")), "pathPattern"
            else:
                p, p_kind = "", ""
            if scheme: schemes.append(scheme)
            if host:   hosts.append(host)
            if scheme and host:
                deeplinks.append(f"{scheme}://{host}{p}")
            if scheme or host:
                low = scheme.lower()
                is_http = low in ("http", "https")
                deep_links.append({
                    "scheme": scheme, "host": host, "port": port,
                    "path": p, "path_kind": p_kind,
                    "browsable": if_browsable, "auto_verify": auto_verify,
                    # A VERIFIED App Link needs https + autoVerify + a host (assetlinks
                    # binding). Everything else is an UNVERIFIED / custom-scheme link —
                    # the higher attack surface (any app can register the same scheme).
                    "app_link": is_http and bool(host),
                    "verified": is_http and auto_verify and bool(host),
                    "custom_scheme": bool(scheme) and not is_http,
                })

    comp_info = {
        "name":       full_name,
        "short_name": short_name,
        "exported":   is_exported,
        "permission": permission,
        "permission_protection": permission_level,
        "read_permission": read_perm,
        "write_permission": write_perm,
        "authorities": authority,
        "actions":    actions,
        "schemes":    schemes,
        "hosts":      hosts,
        "deeplinks":  deeplinks,
        "deep_links": deep_links,   # structured scheme→host→path + BROWSABLE/autoVerify
        "browsable":  browsable,
        "is_launcher": is_launcher,  # RUN 32: needed by the post-loop StrandHogg 2.0 pass
    }

    # Add to attack surface
    key_map = {"activity": "activities", "service": "services",
               "receiver": "receivers", "provider": "providers"}
    results["attack_surface"][key_map[comp_type]].append(comp_info)

    if not is_exported:
        return

    # Phase B: every exported-component finding below targets this component's
    # decompiled class. Tagging file_path with the class FQN lets the source
    # resolver open the jadx/apktool source and enable View Code (never the
    # raw manifest binary). Patched in once at the end of the function.
    _component_finding_start = len(results["findings"])

    if permission and permission_level in {"normal", "dangerous", "unknown"}:
        # Protection-level-aware copy: never claim a third-party app can hold a
        # signature/system permission — that guard is the {normal,dangerous,unknown}
        # gate above (signature-protected components never reach this branch).
        _reach_note = {
            "normal":    "Any third-party app can request and hold a `normal`-level permission, so this boundary does not restrict who can reach the component.",
            "dangerous": "A `dangerous` permission is grantable to any third-party app (subject to a runtime user grant), so a malicious app can obtain it and reach the component.",
            "unknown":   "The protection level of this permission could not be resolved, so it cannot be relied on as an access boundary.",
        }.get(permission_level, "The protection level of this permission does not reliably restrict access.")
        results["findings"].append({
            "rule_id":        "manifest_weak_exported_permission",
            "title":          f"Weak Exported Component Permission Protection — {short_name}",
            "severity":       "medium",
            "category":       "Attack Surface",
            "description":    f"Exported {comp_type} `{short_name}` is protected only by `{permission}` with protection level `{permission_level}`. {_reach_note}",
            "impact":         "This component may remain externally reachable despite a declared permission boundary.",
            "recommendation": "Use signature-level permissions for exported privileged components or set android:exported=\"false\".",
            "cwe":            "CWE-926",
            "masvs":          "MASVS-PLATFORM-1",
            "owasp":          "M4",
        })

    # ── Exported component findings ───────────────────────────────────────────
    adb_intent = f"adb shell am start -n {pkg}/{full_name}" if comp_type == "activity" else \
                 f"adb shell am startservice -n {pkg}/{full_name}" if comp_type == "service" else \
                 f"adb shell am broadcast -a {actions[0] if actions else 'ACTION'} -n {pkg}/{full_name}"

    exp_sev = _exported_severity(comp_type, short_name, browsable, schemes, deeplinks, actions)

    if comp_type == "activity" and not permission:
        if browsable and not any(s in ["http", "https"] for s in schemes):
            # Custom scheme deeplink
            for dl in deeplinks:
                results["findings"].append({
                    "rule_id":        "manifest_custom_scheme_deeplink",
                    "title":          f"Custom Scheme Deeplink Hijacking Surface — {short_name}",
                    "severity":       "high",
                    "category":       "Deeplinks",
                    "description":    f"Activity handles custom URL scheme `{dl}` without Android App Links verification. "
                                      "Any app on the device can register the same scheme and intercept these intents.",
                    "impact":         "Malicious app can steal deeplink payloads including OAuth tokens, reset tokens, and session data.",
                    "poc":            f"# Check assetlinks.json\ncurl https://{hosts[0] if hosts else 'host'}/.well-known/assetlinks.json\n\n# Test deeplink\nadb shell am start -a android.intent.action.VIEW -d '{dl}?token=test' {pkg}",
                    "recommendation": "Migrate to Android App Links (https:// with verified assetlinks.json). Validate all incoming deeplink data.",
                })
        elif browsable or schemes or deeplinks:
            # Exported activity that accepts URLs/data — high reachable impact.
            results["findings"].append({
                "rule_id":        "manifest_exported_url_activity",
                "title":          f"Exported URL-Handling Activity — {short_name}",
                "severity":       exp_sev,
                "category":       "Attack Surface",
                "description":    f"Activity `{short_name}` is exported and accepts external URL/intent data ({', '.join(deeplinks or schemes or actions) or 'intent data'}) without a permission. Attacker-controlled input reaches this entry point.",
                "impact":         "Untrusted URLs/intents can drive sensitive in-app flows (open redirect, WebView injection, parameter tampering).",
                "poc":            adb_intent,
                "recommendation": "Validate all incoming URL/intent data and restrict the activity with a permission or android:exported=\"false\" if external access is not required.",
            })
        elif not actions:
            results["findings"].append({
                "rule_id":        "manifest_exported_activity",
                "title":          f"Exported Activity Without Protection — {short_name}",
                "severity":       exp_sev,
                "category":       "Attack Surface",
                "description":    f"Activity `{short_name}` is exported without a required permission or intent filter. Any app can launch it.",
                "impact":         "Unauthorized activity launch may bypass authentication or trigger unintended app flows.",
                "poc":            adb_intent,
                "recommendation": "Add android:permission attribute or set android:exported=\"false\" if external access is not required.",
            })

    elif comp_type == "service" and not permission:
        results["findings"].append({
            "rule_id":        "manifest_exported_service",
            "title":          f"Exported Service Without Permission — {short_name}",
            "severity":       exp_sev,
            "category":       "Attack Surface",
            "description":    f"Service `{short_name}` is exported without a required permission. Any app can bind or start it.",
            "impact":         "Third-party apps can interact with this service to trigger unintended background operations.",
            "poc":            adb_intent,
            "recommendation": "Add android:permission to restrict service access.",
        })

    elif comp_type == "receiver" and not permission:
        results["findings"].append({
            "rule_id":        "manifest_exported_receiver",
            "title":          f"Exported Broadcast Receiver Without Permission — {short_name}",
            "severity":       exp_sev,
            "category":       "Attack Surface",
            "description":    f"BroadcastReceiver `{short_name}` is exported without required permission. "
                              "Any app can send broadcasts to trigger it.",
            "impact":         "Attacker-controlled app can send crafted broadcasts to manipulate app state.",
            "poc":            adb_intent,
            "recommendation": "Add android:permission or use LocalBroadcastManager for internal broadcasts.",
        })

    elif comp_type == "provider":
        if not (permission or read_perm or write_perm):
            results["findings"].append({
                "rule_id":        "manifest_exported_provider",
                "title":          f"Exported Content Provider Without Permission — {short_name}",
                "severity":       "high",
                "category":       "Attack Surface",
                "description":    f"ContentProvider `{short_name}` (authority: `{authority}`) is exported without read/write permissions. "
                                  "Any app can query, insert, update, or delete data.",
                "impact":         "Potential unauthorized data access or manipulation including SQLi via ContentProvider URIs.",
                "poc":            f"# Query provider\nadb shell content query --uri content://{authority}/\n\n# Or via app\nContentResolver cr = getContentResolver();\nCursor c = cr.query(Uri.parse(\"content://{authority}/\"), null, null, null, null);",
                "recommendation": "Add readPermission and writePermission with appropriate protectionLevel. Implement URI permission grants.",
                "cwe":            "CWE-926",
                "masvs":          "MASVS-PLATFORM-1",
                "owasp":          "M4",
            })

    def _sub_attr(el, name):
        return el.get(ns(name)) or el.get(name)

    # ── A: Task hijacking / StrandHogg (exported activities) ──────────────────
    # A non-default android:taskAffinity (including empty "") or a singleTask/
    # singleInstance launchMode lets a malicious app inject its own activity into
    # this task and overlay-spoof it (StrandHogg / StrandHogg 2.0). Exported only.
    if comp_type == "activity":
        # NB: read taskAffinity directly (not via attr()) so an EMPTY string ""
        # (StrandHogg 2.0's classic marker) is preserved rather than collapsed to None
        # by the `x or y` fallback.
        task_affinity = elem.get(ns("taskAffinity"))
        if task_affinity is None:
            task_affinity = elem.get("taskAffinity")
        launch_mode = (attr("launchMode") or "").strip()
        non_default_affinity = task_affinity is not None and task_affinity != pkg
        risky_launch = launch_mode.lower() in ("singletask", "singleinstance")
        if non_default_affinity or risky_launch:
            label = attr("label") or ""
            blob = f"{short_name} {label}".lower()
            sensitive = any(t in blob for t in ("login", "auth", "payment", "pin"))
            # MEDIUM by default; HIGH for a sensitive flow or the LAUNCHER/main activity.
            th_sev = "high" if (sensitive or is_launcher) else "medium"
            reasons = []
            if non_default_affinity:
                reasons.append(f'a non-default android:taskAffinity="{task_affinity}"')
            if risky_launch:
                reasons.append(f'android:launchMode="{launch_mode}"')
            spec = ({"attr": "launchMode", "value": launch_mode} if risky_launch
                    else {"attr": "taskAffinity"})
            scope = ("the LAUNCHER/main activity" if is_launcher
                     else "a security-sensitive activity" if sensitive else "an exported activity")
            results["findings"].append({
                "rule_id":        "manifest_task_hijacking",
                "title":          f"Task Hijacking / StrandHogg Risk — {short_name}",
                "severity":       th_sev,
                "category":       "Attack Surface",
                "description":    (f"Exported activity `{short_name}` declares {' and '.join(reasons)}. "
                                   "A malicious app can set a matching taskAffinity (or abuse the "
                                   "singleTask/singleInstance launch mode) to inject its own activity into "
                                   "this task and present a spoofed overlay in place of the real screen "
                                   f"(StrandHogg / StrandHogg 2.0). This is {scope}."),
                "impact":         ("Task injection lets an attacker phish credentials, capture input, or "
                                   "hijack the UI flow while the user believes they are in the real app."),
                "recommendation": ('Avoid singleTask/singleInstance for exported activities and do not set a '
                                   'non-default taskAffinity; set android:exported="false" where external '
                                   "launch is not required. Target API 30+ for the StrandHogg 2.0 platform "
                                   "mitigations and verify task reparenting cannot be abused."),
                "cwe":            "CWE-926",
                "masvs":          "MASVS-PLATFORM-1",
                "owasp":          "M4",
                "manifest_evidence_spec": spec,
            })

    # ── B: ContentProvider grant-uri-permission / path-permission ─────────────
    if comp_type == "provider":
        prov_strength = _perm_strength(permission_level)
        # (1) Wildcard <grant-uri-permission> — grants temp access to ANY path.
        for gup in elem.iter("grant-uri-permission"):
            gpath = (_sub_attr(gup, "path") or "").strip()
            gpattern = (_sub_attr(gup, "pathPattern") or "").strip()
            if gpath == "/" or gpattern == ".*":
                wildcard = "/" if gpath == "/" else ".*"
                # A wildcard grant on a weakly/un-protected provider is HIGH; a
                # signature-protected provider is MEDIUM (the grant still defeats
                # any path scoping, but only signed apps reach the provider at all).
                gsev = "medium" if prov_strength >= 3 else "high"
                spec = ({"attr": "path", "value": "/"} if gpath == "/"
                        else {"attr": "pathPattern", "value": ".*"})
                results["findings"].append({
                    "rule_id":        "manifest_provider_wildcard_grant_uri",
                    "title":          f"Wildcard grant-uri-permission — {short_name}",
                    "severity":       gsev,
                    "category":       "Attack Surface",
                    "description":    (f"ContentProvider `{short_name}` (authority: `{authority}`) declares a "
                                       f"<grant-uri-permission> with a wildcard path (`{wildcard}`), so it can "
                                       "grant temporary read/write access to ANY URI under the provider — "
                                       "defeating a path-scoped permission model."),
                    "impact":         ("An app receiving a wildcard URI grant can read or write any record the "
                                       "provider exposes, not just the intended path."),
                    "recommendation": ("Grant URI permissions to specific paths only (android:path / "
                                       "android:pathPrefix), never `/` or pathPattern `.*`. Prefer explicit, "
                                       "short-lived per-URI FLAG_GRANT_READ_URI_PERMISSION grants."),
                    "cwe":            "CWE-926",
                    "masvs":          "MASVS-PLATFORM-1",
                    "owasp":          "M4",
                    "manifest_evidence_spec": spec,
                })
                break  # one wildcard-grant finding per provider
        # (2) <path-permission> weaker than the provider's own android:permission.
        if permission and prov_strength > 0:
            for pp in elem.iter("path-permission"):
                pp_perm = _sub_attr(pp, "permission")
                for role, p in (("read", _sub_attr(pp, "readPermission") or pp_perm),
                                ("write", _sub_attr(pp, "writePermission") or pp_perm)):
                    if not p or p == permission:
                        continue
                    pp_level = _permission_protection_level(p, results)
                    if _perm_strength(pp_level) < prov_strength:
                        pp_path = (_sub_attr(pp, "path") or _sub_attr(pp, "pathPrefix")
                                   or _sub_attr(pp, "pathPattern") or "?")
                        results["findings"].append({
                            "rule_id":        "manifest_path_permission_weaker",
                            "title":          f"path-permission weaker than provider permission — {short_name}",
                            "severity":       "high" if _perm_strength(pp_level) <= 1 else "medium",
                            "category":       "Attack Surface",
                            "description":    (f"ContentProvider `{short_name}` requires `{permission}` "
                                               f"({permission_level}) but a <path-permission> for `{pp_path}` "
                                               f"only requires `{p}` ({pp_level}) for {role} access — a weaker "
                                               "boundary that lets a less-privileged app reach that path."),
                            "impact":         ("An app that cannot satisfy the provider's permission can still "
                                               f"{role} the exposed path, bypassing the intended access control."),
                            "recommendation": ("Make every <path-permission> read/writePermission at least as "
                                               "strong as the provider's android:permission (prefer signature)."),
                            "cwe":            "CWE-926",
                            "masvs":          "MASVS-PLATFORM-1",
                            "owasp":          "M4",
                            "manifest_evidence_spec": ({"attr": "readPermission", "value": p} if role == "read"
                                                       else {"attr": "writePermission", "value": p}),
                        })
                        break  # one finding per path-permission element

    if annotate is not None:
        annotate(full_name, pkg, results, _component_finding_start)

def _permission_protection_level(permission: str, results: dict) -> str:
    if not permission:
        return "none"
    # A self-declared custom permission's real protectionLevel wins.
    for perm in results.get("manifest_permissions", []):
        if perm.get("name") == permission:
            return perm.get("protection_level", "unknown")
    # AOSP signature/privileged/system permissions (DUMP, WRITE_SECURE_SETTINGS,
    # BIND_*, …) are NOT grantable to an ordinary third-party app — never "normal".
    if is_signature_or_system_permission(permission):
        return "signature"
    if permission.startswith("android.permission."):
        return "dangerous" if permission in DANGEROUS_PERMISSIONS else "normal"
    return "unknown"
