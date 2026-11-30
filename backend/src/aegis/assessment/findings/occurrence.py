"""Disambiguate new occurrences without rewriting historical analyst keys."""
import hashlib


def assign_occurrence_keys(findings, key_for):
    groups = {}
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("finding_key") or finding.get("canonical_id"):
            continue
        groups.setdefault(key_for(finding), []).append(finding)
    for base, members in groups.items():
        contexts = {}
        for finding in members:
            # Component names already distinguish the base key.
            fields = () if finding.get("component") or finding.get("component_name") else (
                "class_name", "method_name", "method", "code_context")
            context = "|".join(str(finding.get(field) or "") for field in fields)
            context = " ".join(context.split())
            suffix = hashlib.sha256(context.encode("utf-8")).hexdigest()[:12] if context.strip("|") else ""
            contexts.setdefault(suffix, []).append(finding)
        for suffix, occurrences in contexts.items():
            if not suffix and len(occurrences) == 1:
                continue
            key = f"{base}::context:{suffix}" if suffix else base
            # shortcut: indistinguishable calls use relative order; method context is needed to survive insertion/reordering.
            ordered = sorted(occurrences, key=lambda f: str(f.get("line") or f.get("line_number") or 0).zfill(12))
            for index, finding in enumerate(ordered, 1):
                finding["finding_key"] = f"{key}::occurrence:{index}" if len(ordered) > 1 else key
