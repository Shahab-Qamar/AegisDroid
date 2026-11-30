"""
Attack Chain Engine v2 (Aegis Droid 2.0, Phase 1.7) — Aegis Droid's flagship analysis.

Builds realistic, evidence-backed, explainable attacker journeys by reasoning
over EVERY prior engine (Ownership, Confidence, Secret Intelligence, Evidence,
Triage) plus the manifest attack surface and reachability. Each chain answers:
where the attack begins, what conditions are required, which findings
participate (required vs supporting), the attacker's objective, what breaks the
chain, and how confident/exploitable it is — with a graph and an analyst
narrative.

It does NOT chain "everything": framework noise, suppressed findings,
documentation examples, false-positive secrets and generated code are never
required links (SAFE CHAINING). Deterministic, modular (capabilities + templates),
and additive — it writes `results['attack_chains_v2']` and leaves the legacy
chain output, findings, severity, reports and UI untouched.

Public API:
    from analyzers.attack_chains import (
        build_chains, annotate, get_engine, register,
        AttackChainEngine, AttackChain, ChainTemplate, tag_capabilities,
        chain_role, CHAIN_VERSION,
    )
"""
from aegis.correlation.attack_chains.bridge import annotate_findings; from aegis.correlation.attack_chains.bridge import to_first_class_findings; from aegis.correlation.attack_chains.bridge import to_quick_summary
from aegis.correlation.attack_chains.config import CHAIN_VERSION
from aegis.correlation.attack_chains.engine import AttackChainEngine; from aegis.correlation.attack_chains.engine import annotate; from aegis.correlation.attack_chains.engine import build_chains; from aegis.correlation.attack_chains.engine import chain_role; from aegis.correlation.attack_chains.engine import get_engine; from aegis.correlation.attack_chains.engine import tag_capabilities
from aegis.correlation.attack_chains.model import AttackChain; from aegis.correlation.attack_chains.model import ChainEdge; from aegis.correlation.attack_chains.model import ChainGraph; from aegis.correlation.attack_chains.model import ChainNode
from aegis.correlation.attack_chains.templates import ChainTemplate; from aegis.correlation.attack_chains.templates import register

__all__ = [
    "AttackChainEngine", "AttackChain", "ChainTemplate", "ChainGraph",
    "ChainNode", "ChainEdge", "build_chains", "annotate", "get_engine",
    "register", "tag_capabilities", "chain_role", "CHAIN_VERSION",
    "annotate_findings", "to_first_class_findings", "to_quick_summary",
]
