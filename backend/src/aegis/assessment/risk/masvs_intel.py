"""
MASVS Coverage Intelligence — Phase 11.

Measures security POSTURE — how much of the OWASP MASVS is implemented — rather
than counting vulnerabilities or exploitability. For each MASVS category it
weighs the weaknesses found against the positive controls detected and produces a
0-100 coverage score + a maturity label, so Aegis Droid can say "Cryptography maturity
is weak" instead of "5 crypto findings".

Pure, deterministic, no network (Task 8). Runs after analyst_intel (reuses the
MASVS mapping it already attached to each finding).

Emits:
  results["masvs_coverage"] — list[CanonicalMasvsCoverage]
  results["masvs_summary"]  — weakness analysis + executive rollup
"""
from __future__ import annotations

import logging

from aegis.assessment.risk.security_controls import corpus_asserts; from aegis.assessment.risk.security_controls import positive_corpus; from aegis.assessment.risk.security_controls import state_of
from aegis.assessment.risk.standards import categories; from aegis.assessment.risk.standards import MASVS_VERSION; from aegis.assessment.risk.standards import MOBILE_TOP10_VERSION

log = logging.getLogger("aegis.masvs_intel")

HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"

# ─── The eight MASVS v2 categories + their expected controls ─────────────────
CATEGORIES = [
    "MASVS-STORAGE", "MASVS-CRYPTO", "MASVS-AUTH", "MASVS-NETWORK",
    "MASVS-PLATFORM", "MASVS-CODE", "MASVS-RESILIENCE", "MASVS-PRIVACY",
]

_EXPECTED_CONTROLS = {
    "MASVS-STORAGE":    ["Encrypted Storage", "No Sensitive Data in External Storage"],
    "MASVS-CRYPTO":     ["Strong Cryptography", "Keystore-backed Keys", "No Hardcoded Keys"],
    "MASVS-AUTH":       ["Biometric Authentication", "Secure Credential Handling"],
    "MASVS-NETWORK":    ["Network Security Config", "Certificate Pinning", "No Cleartext Traffic"],
    "MASVS-PLATFORM":   ["Safe WebView Configuration", "Protected Components", "Validated Deep Links"],
    "MASVS-CODE":       ["Safe Input Handling", "Up-to-date Dependencies"],
    "MASVS-RESILIENCE": ["Root/Tamper Detection", "Integrity / Attestation", "Strong App Signing"],
    "MASVS-PRIVACY":    ["Minimal Permissions", "Data Minimization"],
}

# ─── Controls owned by the security_controls authority (Task 3) ──────────────
# These four are resolved once, for the whole scan, by `security_controls.resolve()`
# and merely read here. MASVS must not re-derive them: a report where the MASVS
# radar marks "Certificate Pinning" present while the findings list says "No
# Certificate Pinning Configured" is the exact contradiction that module exists to
# prevent. `state_of` returns the shared decision.
#
#   masvs control name -> (category, control key, states that count as implemented)
_RESOLVED_CONTROLS = [
    ("Certificate Pinning", "MASVS-NETWORK", "cert_pinning", ("present",)),
    ("No Cleartext Traffic", "MASVS-NETWORK", "cleartext", ("blocked",)),
    ("Root/Tamper Detection", "MASVS-RESILIENCE", "root_detection", ("present",)),
    ("Integrity / Attestation", "MASVS-RESILIENCE", "safetynet_play_integrity", ("present",)),
]

# ─── MASVS-local positive control signals ────────────────────────────────────
# Controls with no cross-subsystem consumer, so MASVS remains their only reader.
# Matched over the shared POSITIVE corpus with the shared negation guard, so a
# weakness finding that merely *names* a control does not count as present.
_SIGNALS = [
    ("Network Security Config", "MASVS-NETWORK",
     ("networksecurityconfig", "network_security_config", "android:networksecurityconfig")),
    ("Biometric Authentication", "MASVS-AUTH",
     ("biometricprompt", "biometricmanager", "fingerprintmanager", "use_biometric",
      "use_fingerprint", "setuserauthenticationrequired")),
    ("Encrypted Storage", "MASVS-STORAGE",
     ("encryptedsharedpreferences", "encryptedfile", "androidx.security.crypto", "masterkey",
      "flutter_secure_storage")),
    ("Keystore-backed Keys", "MASVS-CRYPTO",
     ("androidkeystore", "android keystore", "keychain", "keygenparameterspec")),
    ("Strong App Signing", "MASVS-RESILIENCE",
     ("signature scheme v2", "signature scheme v3", "apk signature scheme v2", "v2/v3 signed")),
    ("Root/Tamper Detection", "MASVS-RESILIENCE",
     ("rootbeer", "flutter_jailbreak_detection")),
]

# Severity → weakness penalty weight.
_SEV_PEN = {"critical": 22, "high": 14, "medium": 7, "low": 3, "info": 0}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _base_category(masvs: str) -> str:
    """'MASVS-CRYPTO-1' -> 'MASVS-CRYPTO'; validated against the 8 categories."""
    found = categories(masvs)
    return found[0] if found else ""


def _finding_categories(finding: dict) -> list[str]:
    found = categories(finding.get("masvs"))
    if found:
        return found
    category = _finding_category(finding)
    return [category] if category else []


def _finding_category(finding: dict) -> str:
    """Resolve a finding to a MASVS base category (Task 2)."""
    cat = _base_category(finding.get("masvs"))
    if cat:
        return cat
    expl = finding.get("analyst_explanation") or {}
    cat = _base_category((expl.get("remediation") or {}).get("masvs"))
    if cat:
        return cat
    # Fall back to the analyst category template's implied area.
    tmpl = expl.get("category_template", "")
    fallback = {
        "WEBVIEW": "MASVS-PLATFORM", "DEEP_LINKS": "MASVS-PLATFORM",
        "INTENT_INJECTION": "MASVS-PLATFORM", "CRYPTO": "MASVS-CRYPTO",
        "SECRETS": "MASVS-CRYPTO", "NETWORK": "MASVS-NETWORK",
        "FIREBASE": "MASVS-NETWORK", "S3": "MASVS-STORAGE",
        "FILE_STORAGE": "MASVS-STORAGE", "CERTIFICATE": "MASVS-RESILIENCE",
        "ROOT_DETECTION": "MASVS-RESILIENCE", "SQL_INJECTION": "MASVS-CODE",
    }.get(tmpl, "")
    return fallback


def _detect_controls(results: dict) -> dict[str, list[str]]:
    """Detect present positive controls per category (Task 3).

    Cross-subsystem controls come from the shared `security_controls` decision;
    MASVS-local ones are matched over the shared positive corpus.
    """
    present: dict[str, list[str]] = {c: [] for c in CATEGORIES}

    for name, category, control, implemented_states in _RESOLVED_CONTROLS:
        if state_of(results, control) in implemented_states:
            present[category].append(name)

    # A bundled SDK is inventory, not evidence its storage API protects app data.
    corpus = positive_corpus({**results, "sdks": []})
    for name, category, patterns in _SIGNALS:
        if "hardening_assessment" in results and name == "Root/Tamper Detection":
            continue  # Shared control decision must not be bypassed by token matching.
        if any(corpus_asserts(corpus, pat) for pat in patterns):
            if name not in present[category]:
                present[category].append(name)

    # Stable order regardless of which source contributed a control.
    return {cat: sorted(names) for cat, names in present.items()}


def _maturity(score: int) -> str:
    return "strong" if score >= 75 else ("moderate" if score >= 45 else "weak")


def build_coverage(results: dict) -> list[dict]:
    """Build the per-category CanonicalMasvsCoverage list (Task 1/4)."""
    findings = [f for f in (results.get("findings") or []) if isinstance(f, dict)
                and not f.get("is_attack_chain")]
    by_cat: dict[str, list[dict]] = {c: [] for c in CATEGORIES}
    for f in findings:
        for category in _finding_categories(f):
            by_cat[category].append(f)

    present = _detect_controls(results)
    coverage: list[dict] = []
    for cat in CATEGORIES:
        # Count only indicators this implementation can actually observe. This
        # denominator is explicitly NOT the official MASVS requirement catalog.
        measurable = {name for name, category, *_ in _SIGNALS + _RESOLVED_CONTROLS if category == cat}
        expected = [name for name in _EXPECTED_CONTROLS[cat] if name in measurable]
        controls_present = present[cat]
        controls_missing = [c for c in expected if c not in controls_present]

        cat_findings = by_cat[cat]
        penalty = min(40, sum(_SEV_PEN.get(f.get("severity", "info"), 0) for f in cat_findings))
        present_ratio = (len(controls_present) / len(expected)) if expected else 0.0
        control_score = present_ratio * 60.0
        hygiene = 40.0 - penalty
        observed = bool(cat_findings or controls_present)
        score = int(round(max(0.0, min(100.0, control_score + hygiene)))) if observed else 0

        signals = len(cat_findings) + len(controls_present)
        confidence = HIGH if signals >= 3 else (MEDIUM if signals >= 1 else LOW)

        worst = sorted(cat_findings, key=lambda f: _SEV_RANK.get(f.get("severity", "info"), 4))
        coverage.append({
            "category": cat,
            "controls_present": controls_present,
            "controls_missing": controls_missing,
            "score": score,
            "maturity": _maturity(score) if observed else "not_assessed",
            "assessment_status": "needs_review" if observed else "not_assessed",
            "score_kind": "heuristic_static_posture",
            "controls_verified": [],
            "controls_unobserved": controls_missing,
            "unimplemented_indicators": [name for name in _EXPECTED_CONTROLS[cat] if name not in measurable],
            "confidence": confidence,
            "evidence": {
                "controls": controls_present,
                "finding_count": len(cat_findings),
                "weaknesses": [{"title": f.get("title"), "severity": f.get("severity")}
                               for f in worst[:5]],
            },
        })
    return coverage


def _risk_weight(f: dict) -> int:
    return {"critical": 3, "high": 2, "medium": 1}.get(f.get("severity"), 0)


def build_summary(results: dict, coverage: list[dict]) -> dict:
    """Weakness analysis (Task 5) + executive rollup (Task 6)."""
    findings = [f for f in (results.get("findings") or []) if isinstance(f, dict)
                and not f.get("is_attack_chain")]
    risk_by_cat: dict[str, int] = {c: 0 for c in CATEGORIES}
    count_by_cat: dict[str, int] = {c: 0 for c in CATEGORIES}
    for f in findings:
        for cat in _finding_categories(f):
            risk_by_cat[cat] += _risk_weight(f)
            count_by_cat[cat] += 1

    assessed = [c for c in coverage if c.get("assessment_status") != "not_assessed"]
    by_score = sorted(assessed, key=lambda c: (c["score"], c["category"]))
    weakest = by_score[0]["category"] if by_score else ""
    highest_risk = max(CATEGORIES, key=lambda c: (risk_by_cat[c], -CATEGORIES.index(c)))
    most_findings = max(CATEGORIES, key=lambda c: (count_by_cat[c], -CATEGORIES.index(c)))

    overall = int(round(sum(c["score"] for c in assessed) / len(assessed))) if assessed else 0
    strong_controls = sorted({ctrl for c in coverage for ctrl in c["controls_present"]})

    return {
        "overall_score": overall,
        "overall_maturity": _maturity(overall) if assessed else "not_assessed",
        "score_kind": "heuristic_static_posture",
        "assessment_status": "needs_review" if assessed else "not_assessed",
        "framework_versions": {"masvs": MASVS_VERSION, "mobile_top10": MOBILE_TOP10_VERSION},
        "unmapped_finding_count": sum(not _finding_categories(f) for f in findings),
        "weakest_category": weakest,
        "weakest_maturity": _maturity(by_score[0]["score"]) if by_score else "",
        "highest_risk_category": highest_risk if risk_by_cat[highest_risk] else "",
        "most_findings_category": most_findings if count_by_cat[most_findings] else "",
        "top_weaknesses": [
            {"category": c["category"], "score": c["score"], "maturity": c["maturity"]}
            for c in by_score[:3]
        ],
        "strong_controls": strong_controls,
        "coverage_radar": [{"category": c["category"], "score": c["score"]} for c in coverage],
    }


def annotate(results: dict) -> dict:
    """Build results["masvs_coverage"] + results["masvs_summary"]. Deterministic."""
    coverage = build_coverage(results)
    summary = build_summary(results, coverage)
    results["masvs_coverage"] = coverage
    results["masvs_summary"] = summary
    from aegis.assessment.risk.standards_assessment import build
    results["standards_assessment"] = build(results)
    log.info("[masvs_intel] overall=%d (%s) weakest=%s controls=%d",
             summary["overall_score"], summary["overall_maturity"],
             summary["weakest_category"], len(summary["strong_controls"]))
    return summary
