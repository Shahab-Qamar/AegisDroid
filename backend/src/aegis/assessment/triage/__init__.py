"""
Intelligent Finding Triage & Noise Reduction Engine (Aegis Droid 2.0, Phase 1.6).

A modular, deterministic, explainable decision engine that gives every finding a
triage decision + visibility recommendation by reasoning over the prior engines
(Ownership, Confidence, Evidence, Secret Intelligence). It dramatically reduces
analyst noise while guaranteeing important findings are never hidden.

Philosophy: *"Never suppress because something is a library. Suppress because the
finding lacks meaningful security value."*

It NEVER deletes a finding: `HiddenByDefault` means "kept, hidden until opt-in".
No severity/confidence/ownership/evidence changes. This is the final quality gate
before Attack Chain v2.

Public API:
    from analyzers.triage import (
        triage, annotate, get_engine, register,
        TriageEngine, TriageContext, Rule, Decision, Visibility, TRIAGE_VERSION,
    )
"""
from aegis.assessment.triage.engine import TriageContext; from aegis.assessment.triage.engine import TriageEngine; from aegis.assessment.triage.engine import annotate; from aegis.assessment.triage.engine import extract_context; from aegis.assessment.triage.engine import get_engine; from aegis.assessment.triage.engine import triage
from aegis.assessment.triage.rules import RULES; from aegis.assessment.triage.rules import Rule; from aegis.assessment.triage.rules import register
from aegis.assessment.triage.states import TRIAGE_VERSION; from aegis.assessment.triage.states import Decision; from aegis.assessment.triage.states import Visibility

__all__ = [
    "TriageEngine", "TriageContext", "Rule", "Decision", "Visibility",
    "triage", "annotate", "get_engine", "register", "extract_context",
    "RULES", "TRIAGE_VERSION",
]
