"""APK manifest metadata and basic application checks without later engines."""
import base64
import mimetypes
import os

from aegis.static.android.android_namespace import ns
from aegis.static.android.manifest_flags import _check_app_flags

def _parse_manifest(apk, results):
    pkg     = apk.get_package()     or ""
    # androguard 4.x renamed get_app_name to get_app_name, but it may need try/except
    try:
        appname = apk.get_app_name() or pkg.split(".")[-1] if pkg else "Unknown"
    except Exception:
        appname = pkg.split(".")[-1] if pkg else "Unknown"

    results["app_name"] = appname
    results["app_info"].update({
        "package":        pkg,
        "app_name":       appname,
        "version_name":   apk.get_androidversion_name() or "?",
        "version_code":   apk.get_androidversion_code() or "?",
        "min_sdk":        apk.get_min_sdk_version()     or "?",
        "target_sdk":     apk.get_target_sdk_version()  or "?",
        "main_activity":  apk.get_main_activity()       or "?",
    })
    _extract_android_app_icon(apk, results)

    # ── Manifest-level binary flags ───────────────────────────────────────────
    try:
        manifest = apk.get_android_manifest_xml()
        app_elem = manifest.find("application")
        if app_elem is not None:
            reference = app_elem.get(ns("networkSecurityConfig")) or ""
            if reference.startswith("@") and "/" not in reference:
                try:
                    reference = apk.get_android_resources().get_resource_xml_name(int(reference[1:], 16)) or reference
                except Exception:
                    pass
            results["app_info"]["network_security_config_resource"] = reference
            _check_app_flags(app_elem, results)
            metadata = []
            for meta in app_elem.findall("meta-data"):
                name = meta.get(ns("name")) or meta.get("name") or ""
                value = meta.get(ns("value")) or meta.get("value") or meta.get(ns("resource")) or meta.get("resource") or ""
                if name:
                    metadata.append({"name": name, "value": value})
            if metadata:
                results["app_info"]["manifest_metadata"] = metadata
        manifest_permissions = []
        for perm in manifest.findall("permission"):
            name = perm.get(ns("name")) or perm.get("name") or ""
            protection = perm.get(ns("protectionLevel")) or perm.get("protectionLevel") or ""
            if name:
                manifest_permissions.append({
                    "name": name,
                    "protection_level": _normalize_protection_level(protection),
                    "raw_protection_level": protection or "unknown",
                })
        results["manifest_permissions"] = manifest_permissions
        # Store manifest as clean string. Register the Android namespace first so
        # attributes serialize with the canonical `android:` prefix instead of the
        # auto-generated `ns0:` — the latter renders as valid-but-unfamiliar XML that
        # looks corrupted/"encrypted" to anyone expecting a normal AndroidManifest.
        try:
            from xml.etree.ElementTree import indent, tostring, register_namespace
            register_namespace("android", "http://schemas.android.com/apk/res/android")
            try:
                indent(manifest)
            except TypeError:
                pass  # indent() not in Python < 3.9
            results["manifest_xml"] = tostring(manifest, encoding="unicode")
        except Exception:
            try:
                from xml.etree.ElementTree import tostring, register_namespace
                register_namespace("android", "http://schemas.android.com/apk/res/android")
                results["manifest_xml"] = tostring(manifest, encoding="unicode")
            except Exception:
                pass
    except Exception:
        pass

    # ── SDK version checks ─────────────────────────────────────────────────────
    try:
        min_sdk = int(apk.get_min_sdk_version() or 0)
        if 0 < min_sdk < 21:
            results["findings"].append({
                "rule_id":        "manifest_low_min_sdk",
                "title":          "Low Minimum SDK Version",
                "severity":       "medium",
                "category":       "Configuration",
                "description":    (f"minSdkVersion is {min_sdk} (Android {_sdk_to_version(min_sdk)}). "
                                  "Concrete OS-level exposures on the supported pre-5.0 devices: the "
                                  "system browser/rendering engine is part of the OS image and is NOT "
                                  "updatable through the Play Store, so browser-engine remote-code-"
                                  "execution bugs fixed in later Android versions remain exploitable; "
                                  "no SELinux enforcing and no default full-disk encryption; no runtime "
                                  "permission model (all permissions are granted at install time); APK "
                                  "Signature Scheme v2 is unavailable, so the app can only be v1-signed "
                                  "(Janus-exploitable, see the signing finding); and TLS 1.2 is not "
                                  "enabled by default."),
                "impact":         "App can be installed on devices with known, unpatchable OS-level vulnerabilities (browser-engine RCE, no full-disk encryption, install-time permissions).",
                "recommendation": "Raise minSdkVersion to at least 23 (Android 6.0) to enforce runtime permissions.",
            })
        elif 0 < min_sdk < 24:
            results["findings"].append({
                "rule_id":        "manifest_below_recommended_min_sdk",
                "title":          "Below-Recommended Minimum SDK",
                "severity":       "low",
                "category":       "Configuration",
                "description":    f"minSdkVersion is {min_sdk}. Android 6 and 7 lack Certificate Transparency and newer TLS defaults.",
                "recommendation": "Consider raising minSdkVersion to 24+ for stronger TLS and security defaults.",
                "impact":         "Users on older OS versions miss security improvements.",
            })
    except (ValueError, TypeError):
        pass

def _normalize_protection_level(protection: str) -> str:
    value = (protection or "").lower()
    if not value:
        return "unknown"
    if "signatureorsystem" in value or "signature|system" in value:
        return "signature"
    if "signature" in value:
        return "signature"
    if "dangerous" in value:
        return "dangerous"
    if "normal" in value:
        return "normal"
    return value.split("|")[0]

def _extract_android_app_icon(apk, results):
    candidate_paths = []
    for method_name in ("get_app_icon",):
        getter = getattr(apk, method_name, None)
        if not callable(getter):
            continue
        try:
            icon_path = getter(max_dpi=65535)
        except TypeError:
            try:
                icon_path = getter()
            except Exception:
                icon_path = None
        except Exception:
            icon_path = None
        if icon_path:
            candidate_paths.append(str(icon_path))

    try:
        manifest = apk.get_android_manifest_xml()
        app_elem = manifest.find("application")
        if app_elem is not None:
            icon_ref = app_elem.get(ns("icon")) or app_elem.get("{http://schemas.android.com/apk/res/android}icon")
            if icon_ref:
                candidate_paths.extend(_expand_android_icon_reference(str(icon_ref)))
    except Exception:
        pass

    seen = set()
    for candidate in candidate_paths:
        for variant in _expand_android_icon_reference(candidate):
            if variant in seen:
                continue
            seen.add(variant)
            icon = _read_android_icon_candidate(apk, variant)
            if not icon:
                continue
            results["app_info"]["icon_data"] = icon["data"]
            results["app_info"]["icon_path"] = variant
            results["app_info"]["icon_source"] = "apk"
            return

def _expand_android_icon_reference(icon_ref: str) -> list[str]:
    ref = (icon_ref or "").strip()
    if not ref:
        return []
    if ref.startswith("@"):
        ref = ref[1:]
    if ref.startswith("res/"):
        base = ref.rsplit(".", 1)[0]
        refs = [base]
    elif "/" in ref:
        refs = [f"res/{ref}"]
    else:
        refs = [ref]

    variants = []
    for base in refs:
        base = base.rsplit(".", 1)[0]
        variants.extend([
            f"{base}.png",
            f"{base}.webp",
            f"{base}.jpg",
            f"{base}.jpeg",
            f"{base}.xml",
        ])
        name = os.path.basename(base)
        if name and name != base:
            variants.extend([
                f"res/mipmap-anydpi-v26/{name}.png",
                f"res/mipmap-anydpi-v26/{name}.webp",
                f"res/mipmap-xxxhdpi-v4/{name}.png",
                f"res/mipmap-xxhdpi-v4/{name}.png",
                f"res/mipmap-xhdpi-v4/{name}.png",
                f"res/drawable-xxxhdpi-v4/{name}.png",
                f"res/drawable-xxhdpi-v4/{name}.png",
                f"res/drawable-xhdpi-v4/{name}.png",
            ])
    return variants

def _read_android_icon_candidate(apk, path: str):
    norm_path = (path or "").replace("\\", "/")
    if not norm_path or norm_path.endswith(".xml"):
        return None
    try:
        raw = apk.get_file(norm_path)
    except Exception:
        raw = None
    if not raw or len(raw) > 800_000:
        return None
    mime = mimetypes.guess_type(norm_path)[0] or "image/png"
    encoded = base64.b64encode(raw).decode("ascii")
    return {"data": f"data:{mime};base64,{encoded}"}

def _sdk_to_version(sdk: int) -> str:
    mapping = {
        16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4",
        21: "5.0", 22: "5.1", 23: "6.0", 24: "7.0",
        25: "7.1", 26: "8.0", 27: "8.1", 28: "9",
        29: "10",  30: "11",  31: "12",  32: "12L",
        33: "13",  34: "14",
    }
    return mapping.get(sdk, str(sdk))
