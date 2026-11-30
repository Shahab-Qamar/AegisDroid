"""
Detection Coverage Expansion & Benchmark Engine (Aegis Droid 2.0, Phase 1.98).

Ensures Aegis Droid never misses legitimate findings that mature scanners (MobSF,
APKLeaks) surface, while preserving Aegis Droid's analyst-first experience. It is a
capability CATALOG + BENCHMARK layer, not a second detection engine:

* ``registry`` / ``catalog`` — the machine-readable record of every detection Aegis Droid
  has, plus the genuine gaps this phase closes (new secret patterns wired into the
  unified ``secret_catalog``; new crypto rules in ``code_rules``).
* ``benchmark`` — compare Aegis Droid vs MobSF vs APKLeaks (common / aegis_droid-only /
  missing / duplicate / better-evidence).
* ``corpus`` — regression baselines (DVIA, InsecureShop, OWASP MSTG, …) so coverage
  never silently regresses.

See ``internal/DETECTION_COVERAGE_ENGINE.md``.
"""
from __future__ import annotations

from aegis.static.coverage import audit; from aegis.static.coverage import benchmark; from aegis.static.coverage import catalog; from aegis.static.coverage import corpus; from aegis.static.coverage import registry
from aegis.static.coverage.registry import CoverageEntry; from aegis.static.coverage.registry import all_entries; from aegis.static.coverage.registry import register; from aegis.static.coverage.registry import summary

__all__ = [
    "registry", "catalog", "benchmark", "corpus", "audit",
    "CoverageEntry", "register", "all_entries", "summary",
]
