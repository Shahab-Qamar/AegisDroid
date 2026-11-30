"""Versioned MASTG reference ledger. Related findings are observations, not passes."""
from functools import lru_cache
from pathlib import Path
import json


@lru_cache(maxsize=1)
def catalog():
    return json.loads((Path(__file__).resolve().parents[2] / "data/owasp_static_tests.json").read_text(encoding="utf-8"))


def build(results):
    reference = catalog()
    platform = str(results.get("platform", "unknown")).lower()
    findings = [f for f in results.get("findings", []) if isinstance(f, dict) and not f.get("is_attack_chain")]
    records = []
    for test in reference["tests"]:
        if test["platform"] != platform:
            continue
        related = [f for f in findings if f.get("rule_id") in test["detector_rule_ids"]]
        records.append({"test_id": test["id"], "title": test["title"], "platform": platform,
                        "maswe": list(test["maswe"]), "masvs": list(test["masvs"]),
                        "profiles": list(test["profiles_from_maswe"]),
                        "techniques": list(test["official_techniques_in_steps"]), "reference_url": test["source_url"],
                        "execution_status": "partial" if related else "not_recorded",
                        "assessment_outcome": "needs_review" if related else "not_assessed",
                        "observations": [{"rule_id": f.get("rule_id"), "file_path": f.get("file_path"), "line": f.get("line"),
                                          "evidence_type": f.get("evidence_type", "static_indicator")} for f in related],
                        "evaluation_reason": "Related built-in rule observations require the official test's contextual evaluation." if related else "No complete test execution/evaluation is recorded; absence of findings is not a pass.",
                        "remaining_work": ["Confirm required source/config/binary inputs and scope", "Review the official observation and evaluation procedure"] + (["Dynamic evidence is also required"] if "dynamic" in test["types"] else [])})
    return {"framework_versions": {"masvs": reference["masvs_version"], "mastg_release": reference["mastg_release"], "mobile_top10": reference["mobile_top10_version"]},
            "reference_date": reference["reference_date"], "reference_commit": reference["mastg_commit"],
            "scope": "Static reference ledger; no dynamic implementation or automatic compliance certification",
            "tests": records, "test_count": len(records), "passed": 0,
            "needs_review": sum(r["assessment_outcome"] == "needs_review" for r in records),
            "not_assessed": sum(r["assessment_outcome"] == "not_assessed" for r in records)}
