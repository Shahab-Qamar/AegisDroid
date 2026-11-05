"""Bounded Android call evidence; never a verdict about runtime enforcement.

Inspired by HALY's call/argument approach; implemented independently.
"""
import os
import re

from aegis.static.sources.source_corpus import SourceCorpus

_CALL = re.compile(r"invoke-(\S+)\s+\{([^}]*)\},\s*(\S+)")
_CONST = re.compile(r"const(?:/4|/16)?\s+([vp]\d+),\s*(-?0x[\da-fA-F]+|-?\d+)\b")
_MOVE = re.compile(r"move(?:/from16|/16)?\s+([vp]\d+),\s*([vp]\d+)\b")
_SCREEN = {
    "Landroid/view/SurfaceView;->setSecure(Z)V": "setSecure",
    "Landroid/view/Window;->setFlags(II)V": "setFlags",
    "Landroid/view/Window;->addFlags(I)V": "addFlags",
    "Landroid/view/Window;->clearFlags(I)V": "clearFlags",
}
_DEBUG = {f"Landroid/os/Debug;->{name}()Z" for name in
          ("isDebuggerConnected", "waitingForDebugger")}


def observe(text, file):
    """Resolve only straight-line integer constants inside one method/block."""
    registers, observations = {}, []
    method = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if line.startswith(".method "):
            method = line.split()[-1]
            registers.clear()
        elif line.startswith(".end method"):
            method = None
            registers.clear()
        if not method or not line:
            continue
        if line.startswith((":", "if-", "goto", "return", "throw", "packed-switch", "sparse-switch", ".catch")):
            registers.clear()
            continue
        match = _CONST.fullmatch(line)
        if match:
            registers[match[1]] = int(match[2], 0) if "x" in match[2] else int(match[2])
            continue
        match = _MOVE.fullmatch(line)
        if match:
            if match[2] in registers:
                registers[match[1]] = registers[match[2]]
            else:
                registers.pop(match[1], None)
            continue
        call = _CALL.fullmatch(line)
        if call:
            signature = call[3]
            if signature not in _SCREEN and signature not in _DEBUG:
                continue
            args = [r.strip() for r in call[2].split(",") if r.strip()]
            if call[1].endswith("/range"):
                span = re.fullmatch(r"([vp])(\d+)\s*\.\.\s*([vp])(\d+)", call[2])
                args = ([f"{span[1]}{n}" for n in range(int(span[2]), int(span[4]) + 1)]
                        if span and span[1] == span[3] and 0 <= int(span[4]) - int(span[2]) < 256 else [])
            if not call[1].startswith("static"):
                args = args[1:]
            values = [registers.get(r) for r in args]
            state = "call_observed"
            reason = "Debugger-check call found; return handling and runtime enforcement are unverified."
            if signature in _SCREEN:
                op = _SCREEN[signature]
                needed = 2 if op == "setFlags" else 1
                state = "needs_review"
                reason = "Relevant arguments could not be resolved in this straight-line block."
                if len(values) == needed and all(v is not None for v in values):
                    flag = values[0]
                    if op == "setSecure":
                        state = "enabled_at_call" if flag else "disabled_at_call"
                    elif op == "setFlags":
                        state = ("enabled_at_call" if flag & 0x2000 else "disabled_at_call") if values[1] & 0x2000 else "unaffected_at_call"
                    elif flag & 0x2000:
                        state = "disabled_at_call" if op == "clearFlags" else "enabled_at_call"
                    else:
                        state = "unaffected_at_call"
                    reason = "Resolved arguments describe this call only; screen coverage, execution and later changes are unverified."
            observations.append({"technique": "screen_protection" if signature in _SCREEN else "anti_debug",
                                 "state": state, "file": file, "method": method,
                                 "line": number, "call": signature, "arguments": values,
                                 "snippet": raw.strip(), "reason": reason,
                                 "ownership": "not_assessed", "reachability": "not_assessed"})
            continue
        if not line.startswith("."):
            # Unknown instructions invalidate all values rather than invent provenance.
            registers.clear()
    return observations


def analyze(apktool_dir, *, corpus=None, results=None):
    result = {"version": 1, "status": "skipped", "reason": "Smali artifacts unavailable; no protection assessment performed.",
              "observations": [], "files_checked": 0, "files_read": 0,
              "skipped_counts": {"over_size_limit": 0, "unreadable": 0}, "skipped_files": [],
              "skipped_files_limit": 100,
              "limitations": "Static call evidence only. Ownership is classified separately; reachability and runtime enforcement are not assessed."}
    if not apktool_dir or not os.path.isdir(apktool_dir):
        return result
    corpus = corpus or SourceCorpus()
    from aegis.assessment.ownership import classify_component_class, context_from_results
    ownership_context = context_from_results(results or {"platform": "android"})
    partial = False
    try:
        for root, dirs, files in corpus.walk(apktool_dir):
            for name in files:
                if not name.endswith(".smali"):
                    continue
                if result["files_checked"] >= 20000 or len(result["observations"]) >= 2000:
                    result.update(status="partial", reason="File or observation limit reached.")
                    return result
                path = os.path.join(root, name)
                result["files_checked"] += 1
                text = corpus.read_text(path, max_bytes=2 * 1024 * 1024)
                if text is None:
                    partial = True
                    try:
                        reason = "over_size_limit" if os.path.getsize(path) > 2 * 1024 * 1024 else "unreadable"
                    except OSError:
                        reason = "unreadable"
                    result["skipped_counts"][reason] += 1
                    if len(result["skipped_files"]) < result["skipped_files_limit"]:
                        result["skipped_files"].append({"file": os.path.relpath(path, apktool_dir).replace("\\", "/"), "reason": reason})
                    continue
                result["files_read"] += 1
                rows = observe(text, os.path.relpath(path, apktool_dir).replace("\\", "/"))
                if rows:
                    declared = re.search(r"^\.class\s+[^\n]*?L([^;\s]+);", text, re.MULTILINE)
                    class_name = declared[1].replace("/", ".") if declared else ""
                    try:
                        owner = classify_component_class(class_name, ctx=ownership_context).to_fields()
                    except Exception:
                        owner = {"owner_type": "Unknown", "owner_reason": "Ownership classification unavailable."}
                    for row in rows:
                        row.update(owner)
                remaining = 2000 - len(result["observations"])
                result["observations"].extend(rows[:remaining])
                if len(rows) > remaining:
                    result.update(status="partial", reason="Observation limit reached.")
                    return result
        if result["files_checked"]:
            result.update(status="partial" if partial else "completed",
                          reason=(f"Skipped {sum(result['skipped_counts'].values())} Smali files: "
                                  f"{result['skipped_counts']['over_size_limit']} over the 2 MiB limit, "
                                  f"{result['skipped_counts']['unreadable']} unreadable.") if partial else "Supported screen and debugger calls checked; no match does not establish absence of protection.")
    except Exception:
        result.update(status="error", reason="Hardening analysis failed; retained observations are incomplete.")
    return result
