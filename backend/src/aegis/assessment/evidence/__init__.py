"""
Unified Evidence Intelligence Engine (Aegis Droid 2.0, Phase 1.5).

Makes evidence a first-class, structured, reusable backend component. For every
finding it builds one aggregated, multi-source `Evidence` bundle — typed,
deduplicated evidence items with quality, verification status, reproduction
steps, correlation, a data-flow view and a deterministic content hash — so every
finding is explainable, reproducible and easy to verify by humans, AI,
consultants and bug bounty hunters.

It ONLY enriches evidence: no new detections, no suppression, no severity/report/
UI changes. Constants live in `config.py`; the model in `model.py`.

Public API:
    from analyzers.evidence import (
        build, annotate, get_engine,
        EvidenceEngine, Evidence, EvidenceItem,
        EvidenceType, Quality, Verification, Source, EVIDENCE_VERSION,
    )

Typical uses:
    * Single finding:  build(canonical_finding)              -> Evidence
    * Whole scan:      annotate(results)                      # additive evidence_bundle
"""
from aegis.assessment.evidence.config import EVIDENCE_VERSION; from aegis.assessment.evidence.config import EvidenceType; from aegis.assessment.evidence.config import Quality; from aegis.assessment.evidence.config import Source; from aegis.assessment.evidence.config import Verification
from aegis.assessment.evidence.engine import EvidenceEngine; from aegis.assessment.evidence.engine import annotate; from aegis.assessment.evidence.engine import build; from aegis.assessment.evidence.engine import classify_type; from aegis.assessment.evidence.engine import collect_items; from aegis.assessment.evidence.engine import get_engine
from aegis.assessment.evidence.model import Evidence; from aegis.assessment.evidence.model import EvidenceItem

__all__ = [
    "EvidenceEngine", "Evidence", "EvidenceItem", "EvidenceType", "Quality",
    "Verification", "Source", "build", "annotate", "get_engine",
    "classify_type", "collect_items", "EVIDENCE_VERSION",
]
