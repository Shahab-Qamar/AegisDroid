"""
SAST adapter layer (Aegis Droid 2.0, Phase 2.4).

External SAST engines feed Aegis Droid's ONE canonical pipeline through a thin adapter that
ONLY executes the engine, parses its output, and converts to canonical findings —
exactly the role APKLeaks plays for pattern detection. Semgrep is the first adapter;
the :class:`~.adapter.SastAdapter` contract + the reusable SARIF normalizer let future
engines (CodeQL, other SAST, raw SARIF import) plug in with no pipeline change.

Public API::

    from analyzers.sast import semgrep, SemgrepAdapter, SastAdapter, sarif_to_canonical, config
    semgrep.run_into(results, scan_dirs, platform="android", framework=...)
"""
from __future__ import annotations

from aegis.static.code.sast import config  # noqa: F401
from aegis.static.code.sast.adapter import SastAdapter; from aegis.static.code.sast.adapter import sarif_to_canonical
from aegis.static.code.sast.semgrep_adapter import SEMGREP as semgrep; from aegis.static.code.sast.semgrep_adapter import SemgrepAdapter

__all__ = ["SastAdapter", "SemgrepAdapter", "semgrep", "sarif_to_canonical", "config"]
