"""Optional LIEF inspection of Android ELF native libraries."""
from __future__ import annotations

import logging
import os

log = logging.getLogger("aegis.lief")

try:
    import lief
    # Silence LIEF's own logger — otherwise every parse prints to stderr.
    try:
        lief.logging.disable()
    except Exception:
        pass
    _LIEF_OK = True
except Exception:
    _LIEF_OK = False


_MEMORY_UNSAFE_LIBC = {
    "strcpy", "strcat", "sprintf", "gets", "scanf",
    "vsprintf", "wcscpy", "wcscat",
}


def available() -> bool:
    return _LIEF_OK


# ─────────────────────────────────────────────────────────────────────────────
# ELF (Android .so)
# ─────────────────────────────────────────────────────────────────────────────
def analyze_elf(so_path: str) -> dict:
    """Deep ELF inspection for Android native libs."""
    if not _LIEF_OK or not os.path.isfile(so_path):
        return {"available": _LIEF_OK}
    try:
        elf = lief.ELF.parse(so_path)
    except Exception as e:
        return {"available": True, "error": str(e)}
    if elf is None:
        return {"available": True, "error": "parse returned None"}

    out: dict = {
        "available":     True,
        "imported_libs": [],
        "imported_syms": [],
        "exported_syms": [],
        "has_nx":        False,
        "has_canary":    False,
        "has_pie":       False,
        "relro":         "none",
        "findings":      [],
    }

    try:
        out["imported_libs"] = list(elf.libraries)
    except Exception:
        pass
    try:
        out["imported_syms"] = [s.name for s in elf.imported_symbols][:2000]
    except Exception:
        pass
    try:
        out["exported_syms"] = [s.name for s in elf.exported_symbols][:2000]
    except Exception:
        pass

    try:
        out["has_pie"] = (elf.header.file_type == lief.ELF.E_TYPE.DYNAMIC)
    except Exception:
        pass

    try:
        out["has_canary"] = any("__stack_chk" in (s.name or "") for s in elf.imported_symbols)
    except Exception:
        pass

    try:
        flags = {seg.type for seg in elf.segments}
        out["has_nx"] = any(str(seg.type).endswith("GNU_STACK") and not (int(seg.flags) & 1) for seg in elf.segments)  # absence = no NX
    except Exception:
        pass

    try:
        has_relro   = any(str(seg.type).endswith("GNU_RELRO") for seg in elf.segments)
        has_bindnow = any(((str(e.tag).endswith("FLAGS_1") and (e.value & 1)) or (str(e.tag).endswith("FLAGS") and (e.value & 8)) or str(e.tag).endswith("BIND_NOW"))
                          for e in elf.dynamic_entries)
        out["relro"] = "full" if has_relro and has_bindnow else "partial" if has_relro else "none"
    except Exception:
        pass

    rel = os.path.basename(so_path)
    if _LIEF_OK:
        symset = set(out["imported_syms"])
        unsafe = symset & _MEMORY_UNSAFE_LIBC
        if unsafe:
            out["findings"].append({
                "title":          f".so Imports Memory-Unsafe libc: {', '.join(sorted(unsafe)[:5])}",
                "severity":       "medium",
                "category":       "Binary Hardening",
                "rule_id":        "elf_unsafe_libc_lief",
                "evidence_type":  "regex_match",
                "file_path":      rel,
                "description":    "Native library imports classic buffer-overflow sinks.",
                "recommendation": "Use bounded equivalents (strlcpy, snprintf). Enable _FORTIFY_SOURCE=2.",
                "confidence":     "medium",
            })

    return out
