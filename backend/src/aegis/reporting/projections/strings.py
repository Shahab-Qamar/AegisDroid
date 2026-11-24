"""Browsable extracted strings with readable values, as requested by the analyst."""
from __future__ import annotations

import re

from aegis.static.common import scan_text_for_secrets
from aegis.assessment.secrets.normalization import mask_value
from aegis.static.sources.string_analyzer import _is_real_email

# A "local part" that is a printf/NSString format placeholder is not an address —
# "%@.app-analytics-services.com" is a runtime-assembled host (same class as RUN 1.1's
# format-string URLs).
_FORMAT_LOCAL_RE = re.compile(r"%[@sdiuf@]|%\d+\$")

# Library-internal contact addresses baked into vendor code. Real addresses, but they are the
# LIBRARY's, not the app's — reporting them as "emails found in the app" is noise.
_LIBRARY_EMAIL_DOMAINS = (
    "openssl.org", "example.com", "example.org", "sqlite.org", "gnu.org",
    "apache.org", "python.org", "golang.org",
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def is_reportable_email(value: str) -> bool:
    """True only for an address that is plausibly the APP's.

    Layer 1 — string_analyzer._is_real_email: kills the Dart-symbol class (leading underscore,
              all-digit domain label, camelCase pseudo-TLD). 91% of this app's raw hits.
    Layer 2 — here: format-string hosts and library-internal addresses.
    """
    v = (value or "").strip()
    if not _is_real_email(v):
        return False
    local, domain = v.split("@", 1)
    # A format placeholder anywhere in the local part: "%@.app-analytics-services.com" splits to
    # local="%", so requiring a character AFTER the % would miss it.
    if "%" in local or _FORMAT_LOCAL_RE.search(local):
        return False
    # An empty domain label ("@.app-…") is a malformed host, not an address.
    if any(not lbl for lbl in domain.split(".")):
        return False
    if any(domain.lower().endswith(d) for d in _LIBRARY_EMAIL_DOMAINS):
        return False
    return True


# Categories whose members are credential CANDIDATES by definition. string_analyzer already
# labels these "…(Potential Secret)" / key / token, so printing their raw value would be
# self-contradicting: the section says "this may be a secret" and then shows it.
_SECRET_CATEGORY_RE = re.compile(r"secret|key|token|credential|password|private", re.I)


def redact(value: str, category: str = "") -> tuple[str, bool]:
    """Return the analyst-requested readable value and its masking flag."""
    return str(value or ""), False



def build(results: dict, extra_emails=None) -> dict:
    """Build results["strings"] from what the scan already gathered. Emits NO findings."""
    sa = results.get("string_analysis") or {}

    categories = []
    for name, entry in sa.items():
        if not isinstance(entry, dict):
            continue
        matches = []
        for m in entry.get("matches") or []:
            if not isinstance(m, dict):
                continue
            shown, masked = redact(m.get("value", ""), name)
            matches.append({"value": shown, "masked": masked,
                            "files": m.get("files") or []})
        categories.append({
            "name": name,
            "severity": entry.get("severity", "info"),
            "description": entry.get("description", ""),
            "count": entry.get("count", len(matches)),
            "matches": matches,
        })
    categories.sort(key=lambda c: (-c["count"], c["name"]))

    # Emails: the string_analysis category (text files) + anything the caller harvested from the
    # binaries. Both go through the SAME two-layer filter.
    raw_emails = {m["value"] for m in (sa.get("Email Address") or {}).get("matches") or []
                  if isinstance(m, dict) and m.get("value")}
    raw_emails.update(row["email"] for row in results.get("emails") or []
                      if isinstance(row, dict) and row.get("email"))
    raw_emails.update(extra_emails or [])
    kept = sorted(e for e in raw_emails if is_reportable_email(e))
    rejected = sorted(e for e in raw_emails if not is_reportable_email(e))

    return {
        "categories": categories,
        "category_count": len(categories),
        "total_matches": sum(c["count"] for c in categories),
        "masked_count": sum(1 for c in categories for m in c["matches"] if m["masked"]),
        "urls": sorted(results.get("endpoints") or [])[:500],
        "ip_evidence": results.get("ips") or [],
        "ips": sorted({i.get("ip") for i in (results.get("ips") or [])
                       if isinstance(i, dict) and i.get("ip")}),
        "emails": kept,
        "emails_rejected": len(rejected),
        "emails_rejected_sample": rejected[:5],
    }
