"""Versioned standards identifiers and exact-token adapters. No network or I/O."""
import re

MASVS_VERSION = "2.1.0"
MOBILE_TOP10_VERSION = "2024"
MASVS_CONTROLS = {
    "MASVS-STORAGE-1": "The app securely stores sensitive data.",
    "MASVS-STORAGE-2": "The app prevents leakage of sensitive data.",
    "MASVS-CRYPTO-1": "The app employs current strong cryptography and uses it according to industry best practices.",
    "MASVS-CRYPTO-2": "The app performs key management according to industry best practices.",
    "MASVS-AUTH-1": "The app uses secure authentication and authorization protocols and follows the relevant best practices.",
    "MASVS-AUTH-2": "The app performs local authentication securely according to the platform best practices.",
    "MASVS-AUTH-3": "The app secures sensitive operations with additional authentication.",
    "MASVS-NETWORK-1": "The app secures all network traffic according to the current best practices.",
    "MASVS-NETWORK-2": "The app performs identity pinning for all remote endpoints under the developer's control.",
    "MASVS-PLATFORM-1": "The app uses IPC mechanisms securely.",
    "MASVS-PLATFORM-2": "The app uses WebViews securely.",
    "MASVS-PLATFORM-3": "The app uses the user interface securely.",
    "MASVS-CODE-1": "The app requires an up-to-date platform version.",
    "MASVS-CODE-2": "The app has a mechanism for enforcing app updates.",
    "MASVS-CODE-3": "The app only uses software components without known vulnerabilities.",
    "MASVS-CODE-4": "The app validates and sanitizes all untrusted inputs.",
    "MASVS-RESILIENCE-1": "The app validates the integrity of the platform.",
    "MASVS-RESILIENCE-2": "The app implements anti-tampering mechanisms.",
    "MASVS-RESILIENCE-3": "The app implements anti-static analysis mechanisms.",
    "MASVS-RESILIENCE-4": "The app implements anti-dynamic analysis techniques.",
    "MASVS-PRIVACY-1": "The app minimizes access to sensitive data and resources.",
    "MASVS-PRIVACY-2": "The app prevents identification of the user.",
    "MASVS-PRIVACY-3": "The app is transparent about data collection and usage.",
    "MASVS-PRIVACY-4": "The app offers user control over their data.",
}


def tokens(value, framework):
    """Read scalar/list legacy tags without substring collisions or guessing editions."""
    if isinstance(value, (list, tuple, set)):
        return list(dict.fromkeys(t for item in value for t in tokens(item, framework)))
    if not isinstance(value, str):
        return []
    patterns = {"masvs": r"\bMASVS-[A-Z]+(?:-\d+)?\b", "owasp": r"\bM(?:10|[1-9])\b", "cwe": r"\bCWE-\d+\b"}
    return list(dict.fromkeys(re.findall(patterns[framework], value.upper())))


def categories(value):
    return list(dict.fromkeys("-".join(t.split("-")[:2]) for t in tokens(value, "masvs")
                              if t in MASVS_CONTROLS or t in {"-".join(c.split("-")[:2]) for c in MASVS_CONTROLS}))


def mobile_for(masvs, cwe=""):
    """Conservative fallback for built-in source rules; not an official crosswalk."""
    cs = set(tokens(cwe, "cwe"))
    if cs & {"CWE-798", "CWE-259", "CWE-522"}:
        return "M1"
    if cs & {"CWE-89", "CWE-78", "CWE-79", "CWE-20", "CWE-611", "CWE-502"}:
        return "M4"
    for category in categories(masvs):
        mapped = {"MASVS-STORAGE": "M9", "MASVS-CRYPTO": "M10", "MASVS-AUTH": "M3",
                  "MASVS-NETWORK": "M5", "MASVS-PLATFORM": "M4", "MASVS-RESILIENCE": "M7",
                  "MASVS-PRIVACY": "M6"}.get(category)
        if mapped:
            return mapped
    return ""
