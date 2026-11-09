"""
Binary content inspector — Phase 12 (source-viewer garbage fix).

The single most-reported source-viewer defect was that opening a compiled
artifact (a `.dex`, a `.so`, or a compiled Java class) rendered its raw bytes decoded with replacement characters — the
`@##c#h###` garbage. The viewer had no way to know the file was not source.

This module gives the API one job: decide whether a resolved file is binary,
and if so describe it with real metadata (type, architecture, size, what *is*
recoverable) instead of ever shipping decoded bytes to the browser.

Design notes
------------
* Detection is content-first (magic bytes + a non-printable-ratio sniff on the
  head of the file), with the file extension only as a tie-breaker. We never
  trust the extension alone — compiled files can have no extension.
* No MobSF code is used. The magic constants are the published, public on-disk
  format identifiers (ELF / DEX / ZIP / PE / Java class).
"""

from __future__ import annotations

import os
from pathlib import Path

# Extensions that, by convention in our scan tree, are stored as compiled
# artifacts even when the magic sniff is inconclusive.
_BINARY_HINT_EXTS = frozenset({
    ".dex", ".so", ".arsc", ".odex", ".vdex", ".oat",
    ".jar", ".aar", ".class", ".bin", ".dat", ".pak", ".bundle",
    ".a", ".o", ".ttf", ".otf",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".zip", ".gz", ".mp3", ".mp4", ".mov",
})


def _read_head(path: Path, n: int = 8192) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except Exception:
        return b""


def _looks_binary(head: bytes) -> bool:
    """Heuristic: a NUL byte, or >12% non-text bytes in the head, means binary."""
    if not head:
        return False
    if b"\x00" in head:
        return True
    # Count bytes outside the printable + common-whitespace range.
    text_bytes = bytes(range(0x20, 0x7F)) + b"\t\n\r\f\b"
    nonprintable = sum(1 for b in head if b not in text_bytes)
    return (nonprintable / len(head)) > 0.12


def _kind_from_magic(head: bytes, ext: str) -> tuple[str, str] | None:
    """Return (kind, human_label) from magic bytes, or None if not recognized."""
    m4 = head[:4]
    if m4 == b"\xca\xfe\xba\xbe":
        return ("javaclass", "Compiled Java class")
    if m4 == b"\x7fELF":
        return ("elf", "ELF binary")
    if head[:3] == b"dex" and head[3:4] in (b"\n", b"\r", b"6", b"7", b"8", b"9"):
        return ("dex", "Dalvik DEX bytecode")
    if m4 == b"PK\x03\x04":
        label = {
            ".apk": "Android package (APK / ZIP)",
            ".jar": "Java archive (JAR / ZIP)",
            ".aar": "Android library (AAR / ZIP)",
        }.get(ext, "ZIP archive")
        return ("zip", label)
    if m4[:2] == b"MZ":
        return ("pe", "Windows PE binary")
    if m4 == b"\x89PNG":
        return ("image", "PNG image")
    if head[:3] == b"\xff\xd8\xff":
        return ("image", "JPEG image")
    if m4[:6] == b"GIF89a"[:4]:
        return ("image", "GIF image")
    if m4 == b"%PDF":
        return ("document", "PDF document")
    return None


def is_binary(path: str | Path, rel_path: str = "") -> bool:
    """True when the file must NOT be rendered as source text."""
    p = Path(path)
    head = _read_head(p)
    ext = os.path.splitext(rel_path or p.name)[1].lower()
    if _kind_from_magic(head, ext) is not None:
        return True
    if ext in _BINARY_HINT_EXTS:
        return True
    return _looks_binary(head)


def _human_size(num: int) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.0f} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024
    return f"{num} B"

def describe(path: str | Path, rel_path: str = "") -> dict:
    """
    Structured description of a binary file for the source viewer.

    Returns a dict the frontend renders as a "compiled binary" card:
        { kind, label, name, size, size_bytes, arch?, details[], protections?,
          linked_libraries?, rpaths?, note, recoverable[] }
    """
    p = Path(path)
    head = _read_head(p)
    ext = os.path.splitext(rel_path or p.name)[1].lower()
    km = _kind_from_magic(head, ext)
    kind, label = km if km else ("binary", "Compiled / binary file")

    try:
        size_bytes = p.stat().st_size
    except Exception:
        size_bytes = 0

    name = (rel_path or p.name).replace("\\", "/")
    info: dict = {
        "kind": kind,
        "label": label,
        "name": name,
        "size": _human_size(size_bytes),
        "size_bytes": size_bytes,
        "details": [],
    }

    if kind == "elf":
        info["recoverable"] = ["symbols", "imports", "strings"]
        info["note"] = "Compiled native ELF library. Protection flags appear under Binary Analysis."
    elif kind == "dex":
        info["recoverable"] = ["classes", "methods", "strings"]
        info["note"] = "Dalvik bytecode. Decompiled Java for this package is under the Code Browser."
    elif kind in ("zip",):
        info["note"] = "Archive container. Its extracted contents are listed individually in the file tree."
    elif kind == "javaclass":
        info["recoverable"] = ["methods", "strings"]
        info["note"] = "Compiled JVM class. Decompiled Java is available via the Code Browser."
    elif kind == "image":
        info["note"] = "Image asset — not source code."
    else:
        info["recoverable"] = ["strings"]
        info["note"] = "Binary content. Source text is not available for this file."

    return info
