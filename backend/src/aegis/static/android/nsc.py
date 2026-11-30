"""Effective Android Network Security Configuration with explicit input limits."""
from datetime import date
from pathlib import Path
import re
import xml.etree.ElementTree as ET

NS = "{http://schemas.android.com/apk/res/android}"


def _xml(raw):
    try:
        return ET.fromstring(raw)
    except ET.ParseError:
        # APK resources may be binary AXML rather than decoded Apktool XML.
        from androguard.core.axml import AXMLPrinter
        return ET.fromstring(AXMLPrinter(raw).get_xml())


def parse(directory, results):
    directory = Path(directory)
    manifest = results.get("manifest_xml") or ""
    app = None
    try:
        manifest_root = _xml(manifest.encode()) if manifest else _xml((directory / "AndroidManifest.xml").read_bytes())
        app = manifest_root.find("application")
    except Exception:
        pass
    reference = results.get("app_info", {}).get("network_security_config_resource", "")
    if not reference and app is not None:
        reference = app.get(NS + "networkSecurityConfig") or app.get("networkSecurityConfig") or ""
    match = re.search(r"(?:^@|:)xml/([A-Za-z0-9_]+)$", reference)
    paths = []
    if match:
        paths = sorted(directory.rglob(match.group(1) + ".xml"))
    elif reference:
        return {"present": False, "assessment_status": "not_assessed", "unresolved_resource": reference}
    elif app is not None:
        return {"present": False, "declared": False, "assessment_status": "not_assessed"}
    else:
        paths = sorted(directory.rglob("*network_security_config*.xml"))
    if not paths:
        return {"present": False, "assessment_status": "not_assessed", "unresolved_resource": reference}
    # Prefer the unqualified resource; qualified alternatives remain visible.
    paths.sort(key=lambda p: (p.parent.name != "xml", str(p)))
    try:
        root = _xml(paths[0].read_bytes())
    except Exception:
        return {"present": False, "parse_error": True, "assessment_status": "error"}
    if root.tag != "network-security-config":
        return {"present": False, "parse_error": True, "assessment_status": "error"}
    try:
        target = int(results.get("app_info", {}).get("target_sdk"))
    except (ValueError, TypeError):
        target = None
    default_cleartext = target < 28 if target is not None else None
    default_anchors = {"system": True, "user": target < 24 if target is not None else None, "custom_certs": []}

    def anchors(element, inherited):
        trust = element.find("trust-anchors")
        if trust is None:
            return inherited
        value = {"system": False, "user": False, "custom_certs": []}
        for cert in trust.findall("certificates"):
            source = cert.get("src", "")
            if source in ("system", "user"):
                value[source] = True
            elif source:
                value["custom_certs"].append({"src": source, "overridePins": cert.get("overridePins", "false") == "true"})
        return value

    def effective(element, parent):
        cleartext = element.get("cleartextTrafficPermitted")
        value = {"cleartextTrafficPermitted": parent["cleartextTrafficPermitted"] if cleartext is None else cleartext == "true",
                 "trust_anchors": anchors(element, parent["trust_anchors"]), "pin_set": parent.get("pin_set")}
        pin = element.find("pin-set")
        if pin is not None:
            expiration = pin.get("expiration", "")
            try:
                expired = date.fromisoformat(expiration) <= date.today() if expiration else False
            except ValueError:
                expired = None
            value["pin_set"] = {"expiration": expiration, "expired": expired,
                                "pins": [{"digest": p.get("digest", "SHA-256"), "value": (p.text or "").strip()} for p in pin.findall("pin")]}
        return value

    defaults = {"cleartextTrafficPermitted": default_cleartext, "trust_anchors": default_anchors, "pin_set": None}
    base_element = root.find("base-config")
    base = effective(base_element, defaults) if base_element is not None else defaults
    domains = []

    def visit(element, parent):
        policy = effective(element, parent)
        names = element.findall("domain")
        domains.append({**policy, "domains": [(d.text or "").strip() for d in names if (d.text or "").strip()],
                        "includeSubdomains": [d.get("includeSubdomains", "false") == "true" for d in names]})
        for child in element.findall("domain-config"):
            visit(child, policy)
    for element in root.findall("domain-config"):
        visit(element, base)
    debug = root.find("debug-overrides")
    debug_value = None
    debuggable = results.get("manifest_security", {}).get("debuggable", {}).get("state")
    if app is not None:
        debuggable = app.get(NS + "debuggable", "false").lower() in ("true", "1")
    else:
        debuggable = debuggable in (True, "true")
    if debug is not None:
        debug_value = {"active": debuggable, "trust_anchors": anchors(debug, {"system": False, "user": False, "custom_certs": []}),
                       "overridePins": any(c.get("overridePins", "true") == "true" for c in debug.findall(".//certificates"))}
    active_pins = [d for d in domains if d.get("pin_set") and d["pin_set"].get("pins") and d["pin_set"].get("expired") is False]
    return {"present": True, "declared": bool(reference), "resource": reference,
            "file": paths[0].relative_to(directory).as_posix(), "xml": ET.tostring(root, encoding="unicode"),
            "resource_variants": [p.relative_to(directory).as_posix() for p in paths],
            "assessment_status": "needs_review", "base_config": base, "debug_overrides": debug_value, "domain_configs": domains,
            "summary": {"has_pinning": bool(active_pins), "pinning_configured": any((d.get("pin_set") or {}).get("pins") for d in domains),
                        "user_ca_trusted": base["trust_anchors"].get("user") is True or any(d["trust_anchors"].get("user") is True for d in domains),
                        "cleartext_global": base["cleartextTrafficPermitted"],
                        "cleartext_domains": [d["domains"] for d in domains if d["cleartextTrafficPermitted"] is True],
                        "pin_override": bool(debug_value and debug_value["active"] and debug_value["overridePins"]),
                        "domain_count": len(domains), "pinned_domain_count": len(active_pins),
                        "scope_note": "Configuration evidence only; first-party ownership, runtime API coverage and resource qualifiers require review."}}
