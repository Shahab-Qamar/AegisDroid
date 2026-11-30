"""Static -> non-executing Android Activity test-plan adapter.

Maps the *existing* V2 'attack_surface.activities' shape into proposed
runtime TestCases. No ADB calls, no mutation, no security confirmation.
"""
from __future__ import annotations

import hashlib
import json
from typing import Mapping, Any


def activity_test_plan(results: Mapping[str, Any], *, max_tests: int = 12) -> dict:
    if not isinstance(results, Mapping):
        raise ValueError("Static results must be a JSON object")
    if not (1 <= max_tests <= 100):
        raise ValueError("max_tests must be between 1 and 100")
    surface = results.get("attack_surface")
    if surface is None:
        surface = {}
    if not isinstance(surface, Mapping):
        raise ValueError("Invalid attack_surface structure")
    activities = surface.get("activities")
    if activities is None:
        activities = []
    if not isinstance(activities, list):
        raise ValueError("Invalid activities structure")
    identity = results.get("app_info") or {}
    package = identity.get("package", "") if isinstance(identity, Mapping) else ""
    tests = []
    skipped = 0
    for item in activities:
        if not isinstance(item, Mapping) or item.get("exported") is not True:
            skipped += 1
            continue
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            skipped += 1
            continue
        if len(tests) >= max_tests:
            break
        # A component launch probe tests reachability, NOT vulnerability impact.
        test_key = f"activity_launch:{name}"
        tests.append({"test_id": hashlib.sha256(test_key.encode()).hexdigest()[:16],
                      "component": name, "type": "activity_launch",
                      "caller": "ADB_SHELL", "execution": "NOT_RUN",
                      "security_verdict": "NOT_ASSESSED",
                      "permission": item.get("permission") or None,
                      "expected_evidence": ["command_result", "timestamp", "component_identity"],
                      "requires_authorization": True})
    return {"schema_version": 1, "mode": "hybrid_plan_preview",
            "scan_id": results.get("scan_id"), "package": package,
            "status": "PLANNED_NOT_EXECUTED", "tests": tests,
            "skipped_entries": skipped,
            "limitations": ["No runtime execution performed",
                            "ADB shell identity differs from ordinary app caller",
                            "No credential/URI typed mutation inference in this initial slice",
                            "Component launch does not confirm a vulnerability"]}
