"""
Evidence Selection Engine — the selector (Aegis Droid 2.0, Phase 1.96).

For each finding Aegis Droid often has several candidate proof files (the app package,
AndroidX, Google Play Services, generated code, …). This engine identifies the ONE
proof an analyst should review — the most relevant, exploitable, reportable,
application-owned evidence — and explains why, demoting the rest to supporting or
rejected. Quality over quantity: one excellent proof beats ten weak ones.

It is additive and non-destructive: it writes a new ``evidence_selection`` block
(``primary`` / ``supporting`` / ``rejected`` + reasons) and a flat
``primary_evidence`` convenience onto each finding. Selected proof is promoted
into legacy display location fields. Analysis ownership and evidence bundles
remain unchanged; the original detection location is retained separately.

Reuses the Ownership Engine (library/owner classification), the Fusion Engine
(per-file engine corroboration) and the Reachability / Attack-Chain / Validation
signals already on each finding — no detection logic is duplicated here. Runs LATE
(after those engines) so every signal is available.
"""
from __future__ import annotations

from aegis.config import load_configuration as _load_configuration
_load_configuration()

import logging
import os

from aegis.assessment.findings.canonical import severity_rank
from aegis.assessment.findings.normalization import _looks_classref
from aegis.assessment.ownership import context_from_results
from aegis.assessment.ownership.types import OwnershipContext; from aegis.assessment.ownership.types import OwnerType
import re

from aegis.assessment.evidence.selection import config as C
from aegis.assessment.evidence.selection import scoring
from aegis.assessment.evidence.selection import snippet as snip
from aegis.assessment.evidence.selection.library import classify_file
from aegis.assessment.evidence.selection.scoring import Candidate; from aegis.assessment.evidence.selection.scoring import SelectionContext
from aegis.assessment.evidence.selection.view import build_evidence_view, _focus_manifest_snippet, _is_manifest_file

log = logging.getLogger("aegis.evidence_selection")


def _truthy_env(name: str) -> bool:
    return str(os.environ.get(name, "")).strip().lower() in ("1", "true", "yes", "on")


def bug_bounty_enabled(results: dict | None = None) -> bool:
    """Bug Bounty Mode is on when the scan options or env request it."""
    if results:
        opts = results.get("options") or {}
        if isinstance(opts, dict) and opts.get("bug_bounty_mode"):
            return True
        if results.get("bug_bounty_mode"):
            return True
    return _truthy_env("AEGIS_BUG_BOUNTY_MODE")


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _is_manifest_derived(f: dict) -> bool:
    path = (f.get("file_path") or "").replace("\\", "/").lower()
    if path.endswith(".xml") and path.rsplit("/", 1)[-1] != "androidmanifest.xml":
        return False
    if str(f.get("evidence_type") or "").lower() == "manifest":
        return True
    cat = str(f.get("category") or "").lower()
    if any(m in cat for m in C.MANIFEST_CATEGORIES):
        return True
    # If a candidate location is already the manifest, the finding is declaration-
    # driven even when its category is ambiguous (e.g. a real manifest finding that
    # was filed under "Configuration"/"Network Security").
    paths = [f.get("file_path") or ""] + [
        e.get("path", "") for e in (f.get("file_evidence") or []) if isinstance(e, dict)]
    return any((p or "").replace("\\", "/").lower().rsplit("/", 1)[-1] in C.MANIFEST_FILENAMES
               for p in paths)


def _manifest_filename(platform: str) -> str:
    return "AndroidManifest.xml"


def _path_excluded(path: str, exclude_paths: set) -> bool:
    """A candidate path matches an excluded (resource-ID class) path when they are
    equal or one is a path-suffix of the other — robust to differing scan roots."""
    if not exclude_paths:
        return False
    p = (path or "").replace("\\", "/").lower()
    for ex in exclude_paths:
        if p == ex or p.endswith("/" + ex) or ex.endswith("/" + p):
            return True
    return False


def _candidates_from_finding(f: dict, platform: str = "android",
                             exclude_paths: set | None = None) -> list[Candidate]:
    """De-duped candidate proof locations for a finding (file_path + file_evidence
    + fusion merged_locations + a synthesized manifest candidate for declaration-
    driven findings).

    ``exclude_paths`` (resource-ID constant classes) are dropped: an R.java / obfuscated
    R class is never a real proof location for a secret or a chain."""
    out: list[Candidate] = []
    seen: set = set()

    def add(path, line, snippet, source):
        path = (path or "").strip()
        if not path:
            return
        if source != "manifest" and _path_excluded(path, exclude_paths):
            return
        line = _int(line)
        key = (path.replace("\\", "/"), line)
        if key in seen:
            return
        seen.add(key)
        out.append(Candidate(file_path=path, line=line, snippet=snippet or "", source=source))

    add(f.get("file_path") or f.get("file"), f.get("line") if f.get("line") is not None else f.get("line_number"),
        f.get("snippet") or f.get("code_context"), "finding")
    for e in f.get("file_evidence") or []:
        if isinstance(e, dict):
            lines = e.get("lines") or []
            add(e.get("path"), lines[0] if lines else None, e.get("snippet"), "file_evidence")
    for loc in f.get("merged_locations") or []:
        if isinstance(loc, dict):
            if f.get("source_resolved") and _looks_classref(loc.get("file_path")):
                continue
            add(loc.get("file_path"), loc.get("line"), "", "fusion")
    # Declaration-driven findings: the manifest is the authoritative proof. Add it as
    # a candidate (if not already present) so an exported component / permission /
    # deep-link finding can point at AndroidManifest.xml instead of the SDK class
    # that implements it. The manifest scoring signal makes it win for these.
    if _is_manifest_derived(f):
        mname = _manifest_filename(platform)
        if not any(c.file_path.replace("\\", "/").lower().endswith(mname.lower()) for c in out):
            add(mname, f.get("line") or 0, f.get("snippet") or "", "manifest")
    # Deterministic candidate order (L4). file_evidence / merged_locations arrive in a
    # nondeterministic order (built from sets upstream), and the selection sort in select() is
    # STABLE and does NOT tiebreak on line — so two candidates in the same file differing only
    # by line (e.g. ViewPager2.java 428 vs 429) kept their nondeterministic input order, making
    # evidence_selection.rejected/supporting change run-to-run. Sorting here by (file, line)
    # makes the stable sort's output reproducible. Does not change WHICH candidates exist, and
    # never overrides a real score difference — only resolves exact ties deterministically.
    out.sort(key=lambda c: (c.file_path.replace("\\", "/").lower(), _int(c.line)))
    return out


def _rule_specificity(f: dict) -> int:
    """Source-confidence / rule-specificity bonus (finding-wide). Higher for precise,
    high-confidence detectors and for findings carrying a specific (non-broad) CWE."""
    spec = 0
    conf = _int(f.get("confidence")) or _int(f.get("overall_confidence"))
    if conf >= 90:
        spec += C.RULE_SPECIFICITY_HIGH
    elif conf >= 75:
        spec += C.RULE_SPECIFICITY_MED
    cwe = str(f.get("cwe") or "").strip().lower()
    m = re.search(r"cwe[-\s]?(\d+)", cwe)
    norm = f"cwe-{m.group(1)}" if m else ""
    if norm and norm not in C.BROAD_CWES_FOR_SPECIFICITY:
        spec += C.RULE_SPECIFICITY_CWE_BONUS
    return spec


def _file_engine_counts(f: dict) -> dict:
    """Per-file count of detection engines that referenced it (from fusion sources)."""
    counts: dict[str, int] = {}
    n_engines = max(_int(f.get("detection_count")), len(f.get("detected_by") or []))
    # Fusion does not record per-file engine attribution, so a corroborated finding
    # credits its merged files; single-file findings credit that file.
    if n_engines >= 2:
        for mf in f.get("merged_files") or ([f.get("file_path")] if f.get("file_path") else []):
            if mf:
                counts[mf] = n_engines
    return counts


def _entry(c: Candidate, finding: dict) -> dict:
    return {
        "file_path": c.file_path,
        "line": c.line,
        "snippet": (_focus_manifest_snippet(c.snippet or "", {**finding, "line": c.line}) if _is_manifest_file(c.file_path)
                    else (c.snippet or "")[:240]),
        "score": c.score,
        "file_score": c.file_score,
        "finding_score": c.finding_score,
        "owner_type": c.classification.owner_type,
        "owner_name": c.classification.owner_name,
        "source": c.source,
        "selected_because": c.reasons,
        "rejected_because": c.penalties,
    }


def select(f: dict, ctx: OwnershipContext | None = None, *,
           bug_bounty: bool = False, already_selected: set | None = None,
           exclude_paths: set | None = None) -> dict:
    """Score a finding's candidate proofs and choose primary/supporting/rejected.

    Returns the ``evidence_selection`` block. Pure w.r.t. the finding except that it
    adds ``(file,line)`` of the chosen primary to ``already_selected`` (cross-finding
    de-noise) when that set is supplied. ``exclude_paths`` drops resource-ID constant
    classes from the candidate set.
    """
    platform = (ctx.platform if ctx and ctx.platform else "android")
    candidates = _candidates_from_finding(f, platform, exclude_paths)
    if not candidates:
        return {"version": C.SELECTION_VERSION, "primary": {}, "supporting": [],
                "rejected": [], "candidate_count": 0,
                "reason": "No proof location available for this finding."}

    is_chain = bool(f.get("is_attack_chain") or f.get("in_attack_chain"))
    sctx = SelectionContext(
        bug_bounty=bug_bounty,
        reachability=str(f.get("reachability") or "").upper(),
        in_attack_chain=is_chain,
        validated=(str(f.get("validation_status") or "").lower() == "valid"
                   or f.get("validated") is True),
        detection_count=max(_int(f.get("detection_count")), 1),
        manifest_derived=_is_manifest_derived(f),
        chain=is_chain,
        already_selected=already_selected if already_selected is not None else set(),
        file_engine_counts=_file_engine_counts(f),
        match_tokens=snip.relevant_tokens(f),
        rule_specificity=_rule_specificity(f),
    )

    for c in candidates:
        c.classification = classify_file(c.file_path, ctx)
        scoring.score(c, sctx)

    # Deterministic ranking: total score desc, then file-intrinsic score, then
    # app-owned, then has-line, then path. (file_score breaks ties where finding-
    # wide bonuses are equal — preferring the higher-quality FILE.)
    candidates.sort(key=lambda c: (
        -c.score, -c.file_score, 0 if c.classification.is_application else 1,
        0 if c.line else 1, c.file_path))

    primary = candidates[0]
    rest = candidates[1:]
    # Snippet quality (Phase 1.96): refine the primary's displayed snippet to the most
    # relevant line — dropping import/comment/brace noise — using the richer finding
    # code_context when the primary IS the finding's own detection site, else the
    # candidate's own captured snippet. Never blanks a snippet (falls back to the
    # original). Only the primary is refined; supporting entries keep their raw snippet.
    ctx_text = (f.get("code_context") if primary.source == "finding" else "") or primary.snippet
    refined = (primary.snippet if _is_manifest_file(primary.file_path) else
               snip.refine_snippet(ctx_text, primary.snippet, sctx.match_tokens))
    if refined:
        if not _is_manifest_file(primary.file_path) and refined != (primary.snippet or "").strip()[:240]:
            # Context carries no source-line origin for a replacement statement.
            primary.line = 0
        primary.snippet = refined
    # Reject on the FILE-intrinsic score so finding-wide corroboration (reachable,
    # attack-chain, validated) never rescues a library/framework file from rejection.
    supporting = [c for c in rest if c.file_score >= C.REJECT_BELOW][:C.MAX_SUPPORTING]
    rejected = [c for c in rest if c.file_score < C.REJECT_BELOW] + \
               [c for c in rest if c.file_score >= C.REJECT_BELOW][C.MAX_SUPPORTING:]

    if already_selected is not None:
        already_selected.add((primary.file_path, primary.line))

    # Framework-only: the finding's ONLY proof is framework/library code (no
    # application/manifest/unknown candidate). The primary is then legitimately a
    # framework file (the "no application-owned evidence exists" exception), but it
    # is flagged + honestly explained so rendering never presents it as app proof.
    def _is_nonframework(c):
        ot = c.classification.owner_type
        return (c.classification.is_application or ot in (OwnerType.UNKNOWN, "")
                or (c.file_path or "").replace("\\", "/").lower().rsplit("/", 1)[-1] in C.MANIFEST_FILENAMES)
    framework_only = not any(_is_nonframework(c) for c in candidates)

    reason = _selection_reason(primary, len(candidates))
    if framework_only:
        reason = ("Only framework/library evidence exists for this finding — no "
                  "application-owned proof was detected. Shown for completeness.")

    return {
        "version": C.SELECTION_VERSION,
        "bug_bounty_mode": bug_bounty,
        "candidate_count": len(candidates),
        "primary": _entry(primary, f),
        "supporting": [_entry(c, f) for c in supporting],
        "rejected": [_entry(c, f) for c in rejected],
        "framework_only": framework_only,
        "reason": reason,
    }


# Owner types whose primary is safe to promote into the finding's display location
# (the analyst's own code / the authoritative manifest). We never promote a
# library/framework/generated file over whatever was already there.
_PROMOTABLE_OWNERS = {OwnerType.APPLICATION, OwnerType.UNKNOWN}


def _check_selected_source(scan_id, path, line, snippet):
    """Only credit a new location after checking its own retained source."""
    if not scan_id or line <= 0:
        return False, None
    from aegis.artifacts import storage
    from aegis.assessment.findings.normalization import _source_match
    try:
        source = storage.resolve_source_file(scan_id, path)
        if not source or not source.as_posix().endswith("/" + path.replace("\\", "/")):
            return False, None
        if source.stat().st_size > storage.DEFAULT_MAX_BYTES or storage._file_is_binary(source, path):
            return False, None
        text = source.read_text(encoding="utf8", errors="replace")
        return line <= len(text.splitlines()), _source_match(path, line, snippet, text)
    except (OSError, ValueError):
        return False, None


def _promote_primary(f: dict, sel: dict, *, scan_id=None) -> bool:
    """Promote the selected primary into the finding's legacy location fields.

    Returns True if a correction was applied. A different file must be application,
    unknown or manifest-owned. Same-file snippet/line corrections are synchronized
    too. The original detection site is preserved; analysis ownership is unchanged.
    """
    prim = (sel or {}).get("primary") or {}
    new_path = prim.get("file_path")
    if not new_path:
        return False
    cur_path = f.get("file_path") or f.get("file") or ""
    cur_line = f.get("line") if f.get("line") is not None else f.get("line_number") or 0
    selected = (new_path, _int(prim.get("line")), prim.get("snippet") or "")
    changed = selected != (cur_path, cur_line, f.get("snippet") or "")
    match = f.get("source_match") or {}
    stale = bool(match) and (match.get("file_path"), match.get("line"), match.get("snippet")) != selected
    if not changed and not stale:
        return False
    owner = prim.get("owner_type")
    is_manifest = new_path.replace("\\", "/").lower().rsplit("/", 1)[-1] in C.MANIFEST_FILENAMES
    if new_path != cur_path and owner not in _PROMOTABLE_OWNERS and not is_manifest:
        return False
    # Preserve the detection site once (idempotent across re-runs).
    f.setdefault("detected_location", {
        "file_path": cur_path,
        "line": cur_line,
        "snippet": f.get("snippet") or "",
        "code_context": f.get("code_context") or "",
    })
    # Resolution belongs to the checked location, not to every candidate in the file.
    if stale:
        f["detected_location"].setdefault("source_match", match)
        f.pop("source_match", None)
    if stale or not match or selected[1] <= 0:
        if f.get("source_resolved"):
            f["detected_location"].setdefault("source_resolved", True)
        f["source_resolved"], match = _check_selected_source(scan_id, *selected)
        if match:
            f["source_match"] = match
    else:
        f["source_resolved"] = bool(match.get("matched"))
    if f["source_resolved"]:
        f["view_code"] = True
        f.pop("unresolved_evidence", None)
        f.pop("source_unavailable_reason", None)
    if not changed:
        return False
    f["legacy_file_path"] = cur_path
    f["file_path"], f["line"], f["snippet"] = selected
    f["line_number"] = f["line"]
    if "file" in f:
        f["file"] = new_path
    if "code_context" in f:
        f["code_context"] = prim.get("code_context") or f["snippet"]
    return True


def _selection_reason(primary: Candidate, n: int) -> str:
    bullets = primary.reasons[:4]
    head = f"Selected from {n} candidate proof file(s)" if n > 1 else "Only available proof"
    if bullets:
        return f"{head}: " + "; ".join(bullets) + "."
    return head + "."


# ── pipeline integration ──────────────────────────────────────────────────────
def _collapse_posture_finding(f: dict, sel: dict) -> None:
    """Collapse a whole-app posture finding to its single selected representative location.

    Called AFTER ``select`` has scored every candidate and chosen the primary, so the best
    (app-owned) proof is preserved. Drops the supporting/rejected candidates and re-points the
    finding's ``file_evidence``/``files``/``file_count`` at the one primary. Purely a de-duplication
    of an app-wide signal — the primary proof does not change."""
    prim = (sel or {}).get("primary") or {}
    if not prim.get("file_path"):
        return
    sel["supporting"] = []
    sel["rejected"] = []
    sel["candidate_count"] = 1
    sel["reason"] = ("Whole-app posture signal — one representative location is shown; "
                     "the same signal recurs across the app.")
    line = prim.get("line") or 0
    f["file_evidence"] = [{"path": prim["file_path"],
                           "lines": [line] if line else [],
                           "snippet": prim.get("snippet", "")}]
    f["files"] = [prim["file_path"]]
    f["file_count"] = 1
    # The fusion engine also recorded every (file,line) in merged_locations — this is the exact
    # field the RUN 19 audit named ("not accrue 125 merged_locations") and the one that carried the
    # L4 jadx line-drift (a library candidate's line flips 428/429 run-to-run). Point it at the one
    # representative too. Only the WHERE fields are touched — detection_count / evidence_count /
    # fusion score are left as-is so the finding's strength and the app score do not move.
    one_loc = [{"file_path": prim["file_path"], "line": line}]
    f["merged_locations"] = list(one_loc)
    fus = f.get("fusion")
    if isinstance(fus, dict) and fus.get("merged_locations"):
        fus["merged_locations"] = list(one_loc)


def annotate(results: dict, *, platform: str | None = None) -> dict:
    """Attach ``evidence_selection`` to every finding (additive, non-destructive).

    Processes findings in severity order so the strongest finding gets first claim
    on a shared proof file (cross-finding de-noise). Runs LATE in the pipeline so
    ownership / confidence / reachability / attack-chain / fusion signals are all
    present. Bug Bounty Mode is auto-detected from scan options / env.
    """
    findings = results.get("findings") or []
    if not isinstance(findings, list):
        return results
    ctx = context_from_results(results)
    if platform and (not ctx.platform or ctx.platform == "unknown"):
        ctx = OwnershipContext(platform=platform, app_packages=ctx.app_packages,
                               app_name=ctx.app_name)
    bb = bug_bounty_enabled(results)
    already: set = set()
    # Resource-ID constant classes (recorded during the secret walk) are never a
    # valid proof location — exclude them so no secret/chain evidence points at an
    # R-constant class.
    exclude_paths = {p.replace("\\", "/").lower() for p in (results.get("resource_id_classes") or [])}

    # Skip bridged secret→finding mirrors: they are removed at reconcile and must
    # not claim a shared proof file in the cross-finding de-noise pass.
    ordered = sorted(
        [f for f in findings if isinstance(f, dict) and not f.get("secret_bridge")],
        key=lambda f: (severity_rank(f.get("severity", "info")),
                       -_int(f.get("overall_confidence"))))
    annotated = multi = corrected = 0
    for f in ordered:
        sel = select(f, ctx, bug_bounty=bb, already_selected=already, exclude_paths=exclude_paths)
        f["evidence_selection"] = sel
        if sel.get("primary"):
            f["primary_evidence"] = sel["primary"]
        # Report-accuracy keystone: stamp the precomputed render view and promote the
        # selected primary into the legacy location fields so EVERY consumer (incl.
        # un-migrated ones and the frontend reading file_path) shows the correct
        # proof. Conservative + reversible: only when the primary is application /
        # manifest owned and differs from the current file_path; the detection site
        # is preserved under f["detected_location"].
        if _promote_primary(f, sel, scan_id=results.get("scan_id")):
            corrected += 1
        # RUN 23: whole-app posture findings (e.g. android_obfuscation_missing) carry one signal
        # spread over many identical locations. Selection has now scored the full candidate set and
        # picked the best (app-owned) primary; collapse the finding to that single representative so
        # the report shows ONE proof, not 100+ duplicates. This also retires the L4 residual: the
        # drift lived only in the rejected library candidates (ViewPager2.java 428/429), which no
        # longer exist once the set is collapsed. The primary is untouched, so no evidence moves.
        if f.get("posture"):
            _collapse_posture_finding(f, sel)
        f["evidence_view"] = build_evidence_view(f, platform=ctx.platform)
        annotated += 1
        if sel.get("candidate_count", 0) > 1:
            multi += 1

    if corrected and "ownership_summary" in results:
        from aegis.assessment.ownership import get_engine
        results["ownership_summary"] = get_engine().summary(findings)
    summary = {
        "version": C.SELECTION_VERSION,
        "bug_bounty_mode": bb,
        "findings_annotated": annotated,
        "multi_candidate_findings": multi,
        "primary_location_corrected": corrected,
    }
    results["evidence_selection_summary"] = summary
    log.info("[evidence_selection] %s | %s", ctx.platform, summary)
    return results
