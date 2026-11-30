"""
Scan Target abstraction (Aegis Droid 2.6 refinement).

Cleanly separates WHAT is analyzed (the *scan target* / ingestion layer) from HOW
it is analyzed (the shared intelligence engines — Ownership → Evidence →
Confidence → Finding Fusion → Attack Chains → Reports — which every analyzer runs
identically). The pipeline is target-agnostic; only ingestion differs per target.

A :class:`ScanTarget` owns ONLY ingestion concerns for one input type:
  * ``extensions``      — which uploaded file extensions select this target,
  * ``platform``        — the results ``platform`` tag downstream surfaces read,
  * ``needs_decompile`` — whether the (APK-only) decompile prepare step runs,
  * ``analyze``         — the analyzer entry point, called with a uniform
                          ``(file_path, scan_id, filename, artifacts)`` signature.

``main.py`` resolves the target from the uploaded file and drives prepare()/analyze
generically, so adding a future target (Infrastructure-as-Code, AI project, cloud
configuration) is a single registry entry here — NO change to the upload endpoint,
the job runner, or any intelligence engine.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable



@dataclass(frozen=True)
class ScanTarget:
    id: str
    label: str
    platform: str
    extensions: tuple[str, ...]
    needs_decompile: bool
    analyze: Callable[[str, str, str, dict], dict]


# ── Analyzer adapters — map the uniform call to each analyzer's own signature ──
def _android(file_path: str, scan_id: str, filename: str, artifacts: dict) -> dict:
    from aegis.scans.pipeline import analyze_apk
    return analyze_apk(file_path, scan_id, filename,
                       jadx_dir=artifacts.get("jadx_dir"),
                       apktool_dir=artifacts.get("apktool_dir"),
                       **({"use_semgrep": False} if not artifacts.get("use_semgrep", True) else {}))


# ── Registry — the single source of truth for supported scan targets ─────────
SCAN_TARGETS: tuple[ScanTarget, ...] = (
    ScanTarget("android", "Android APK", "android", (".apk",), True, _android),
)

_BY_EXT: dict[str, ScanTarget] = {
    ext: t for t in SCAN_TARGETS for ext in t.extensions
}


def resolve_target(ext_or_filename: str) -> ScanTarget | None:
    """Resolve a scan target from a file extension or filename. Returns None when
    no target accepts it (the caller surfaces a 400 with :func:`accepted_extensions`)."""
    s = (ext_or_filename or "").lower().strip()
    if not s:
        return None
    if "." in s:
        s = "." + s.rsplit(".", 1)[-1]   # filename or ".ext" → ".ext"
    else:
        s = "." + s                       # bare "apk" → ".apk"
    return _BY_EXT.get(s)


def accepted_extensions() -> list[str]:
    """Sorted list of every accepted upload extension across all targets."""
    return sorted(_BY_EXT.keys())
