"""
Bug Bounty Intelligence & Reportability Engine (Aegis Droid 2.0, Phase 1.8).

Aegis Droid's final intelligence layer. It estimates whether an experienced
researcher/triager would consider a finding (or attack chain) actionable &
reportable — a deterministic 0-100 reportability score, a state, research value /
verification effort / business impact, explainable positive & negative signals,
and a recommended next step — by consuming EVERY prior engine (Ownership,
Confidence, Secret Intelligence, Evidence, Triage, Attack Chains).

It assists analysts; it never replaces human judgment, and it never modifies or
removes findings/chains (guidance only). Deterministic, explainable, modular
(signal registry + a program-policy hook for future banking/healthcare/… modes).

Public API:
    from analyzers.bug_bounty import (
        assess_finding, assess_chain, annotate, get_engine, register,
        BugBountyEngine, ProgramPolicy, State, NextStep, Signal, BB_VERSION,
    )
"""
from aegis.assessment.bug_bounty.config import BB_VERSION; from aegis.assessment.bug_bounty.config import DEFAULT_POLICY; from aegis.assessment.bug_bounty.config import Level; from aegis.assessment.bug_bounty.config import NextStep; from aegis.assessment.bug_bounty.config import ProgramPolicy; from aegis.assessment.bug_bounty.config import State
from aegis.assessment.bug_bounty.engine import BBContext; from aegis.assessment.bug_bounty.engine import BugBountyEngine; from aegis.assessment.bug_bounty.engine import annotate; from aegis.assessment.bug_bounty.engine import assess_chain; from aegis.assessment.bug_bounty.engine import assess_finding; from aegis.assessment.bug_bounty.engine import get_engine
from aegis.assessment.bug_bounty.signals import Signal; from aegis.assessment.bug_bounty.signals import register

__all__ = [
    "BugBountyEngine", "BBContext", "ProgramPolicy", "DEFAULT_POLICY", "State",
    "NextStep", "Level", "Signal", "assess_finding", "assess_chain", "annotate",
    "get_engine", "register", "BB_VERSION",
]
