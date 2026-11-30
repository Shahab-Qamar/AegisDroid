"""Ordered evidence, assessment and report projection; preserves the existing sequence."""
def finalize_results(results, scan_id, apk_path, apktool_dir, corpus, overall_started):
    # Resolve established engine helpers at call time to preserve compatibility and avoid cycles.
    from aegis.static.android.android_analyzer import _add_domain_intel_summary; from aegis.static.android.android_analyzer import _add_exported_webview_attack_chain; from aegis.static.android.android_analyzer import _add_malware_permission_findings; from aegis.static.android.android_analyzer import _apply_finding_validation_layer; from aegis.static.android.android_analyzer import _build_certificate_security_overview; from aegis.static.android.android_analyzer import _build_quick_summary; from aegis.static.android.android_analyzer import _enrich_findings_with_standards; from aegis.static.android.android_analyzer import _record_module_metric; from aegis.static.android.android_analyzer import _stage; from aegis.static.android.android_analyzer import analyze_certificate; from aegis.static.android.android_analyzer import analyze_malware_permissions; from aegis.static.android.android_analyzer import calculate_score; from aegis.static.android.android_analyzer import check_assetlinks; from aegis.static.android.android_analyzer import check_domains; from aegis.static.android.android_analyzer import check_firebase_db; from aegis.static.android.android_analyzer import check_s3_buckets; from aegis.static.android.android_analyzer import compute_severity_summary; from aegis.static.android.android_analyzer import dedupe_findings; from aegis.static.android.android_analyzer import detect_trackers; from aegis.static.android.android_analyzer import finding_model; from aegis.static.android.android_analyzer import log; from aegis.static.android.android_analyzer import posture_analyzer; from aegis.static.android.android_analyzer import reachability_engine; from aegis.static.android.android_analyzer import scan_storage; from aegis.static.android.android_analyzer import sort_findings; from aegis.static.android.android_analyzer import sort_findings_by_priority; from aegis.static.android.android_analyzer import synthesize_attack_chains; from aegis.static.android.android_analyzer import time; from aegis.static.android.android_analyzer import trust_engine; from aegis.static.android.android_analyzer import validate_secrets
    cert_started = time.perf_counter()
    log.info(f"[{scan_id}] stage=certificate start")
    analyze_certificate(apk_path, results)
    results["certificate"]["security_overview"] = _build_certificate_security_overview(results.get("certificate", {}), apk_path)
    _record_module_metric(results, "certificate_analysis", cert_started, available=results.get("certificate", {}).get("available"))
    _stage(scan_id, "certificate", cert_started)

    # ── Fix cert unavailable message ─────────────────────────────────────────
    if not results.get("certificate", {}).get("available"):
        scheme = results.get("certificate", {}).get("scheme", [])
        scheme_str = "/".join(s.upper() for s in scheme) or "v2/v3"
        results["certificate"]["unavailable_reason"] = (
            f"APK uses {scheme_str} signature scheme. "
            "Limited certificate extraction available via META-INF parsing. "
            "Full details require apksigner or androguard."
        )

    # ── NEW: Live Checks ──────────────────────────────────────────────────────
    live_checks_started = time.perf_counter()
    log.info(f"[{scan_id}] stage=live_checks start")
    from aegis.integrations.policy import live_disabled
    blocked = live_disabled()
    if not blocked:
        check_firebase_db(results)
        check_assetlinks(results)
        try:
            check_s3_buckets(results)
        except Exception:
            log.warning("S3 check failed")
    _record_module_metric(results, "live_checks", live_checks_started,
                          execution_status="skipped" if blocked else None,
                          reason="network policy" if blocked else None)
    _stage(scan_id, "live_checks", live_checks_started)

    # ── Strings section (browsable; emits NO findings) ────────────────────────
    # Every value goes through the secret-redaction gate before it can reach
    # the report — a Strings section that printed a credential would be a leak, not a feature.
    try:
        from aegis.reporting.projections import strings as strings_section
        results["strings"] = strings_section.build(results)
    except Exception:
        log.exception("[strings] Android strings section failed")

    # ── NEW: Tracker Detection ────────────────────────────────────────────────
    tracker_started = time.perf_counter()
    package_hints = set(results.get("app_info", {}).get("package_hints", []))
    # RUN 33 — match against the full DEX class inventory (pop the transient so it never
    # serializes) + observed endpoints for confidence tiering. Falls back to prefix-only when
    # the inventory is unavailable (androguard missing / parse failure).
    dex_classes = results.pop("_dex_classes", None) or set()
    results["trackers"] = detect_trackers(
        package_hints, class_names=dex_classes, endpoints=results.get("endpoints")
    ) if (package_hints or dex_classes) else []
    _record_module_metric(results, "tracker_detection", tracker_started, trackers=len(results.get("trackers", [])))

    # ── NEW: Malware Permission Analysis ──────────────────────────────────────
    malware_started = time.perf_counter()
    all_perms = results.get("permissions", {}).get("all", [])
    results["malware_perms"] = analyze_malware_permissions(all_perms)
    _add_malware_permission_findings(results)
    _record_module_metric(results, "malware_permission_analysis", malware_started, overlap=results.get("malware_perms", {}).get("malware_permission_overlap"))

    # ── NEW: Domain Geo/Intel Check ───────────────────────────────────────────
    domains_started = time.perf_counter()
    log.info(f"[{scan_id}] stage=domains start")
    if not blocked:
        check_domains(results.get("endpoints", []), results)
    _add_domain_intel_summary(results)
    _add_exported_webview_attack_chain(results)
    _enrich_findings_with_standards(results)
    _record_module_metric(results, "domain_intelligence", domains_started, execution_status="skipped" if blocked else None, domains=len(results.get("domain_intel", [])))
    _stage(scan_id, "domains", domains_started)

    # ── Cross-dedup: remove JWT-looking secrets already surfaced by JWT scanner ─
    # The JWT scanner produces results["jwts"] which are shown in their own UI
    # section. Any secret entry whose value matches a known JWT (eyJ…) should be
    # removed from results["secrets"] to prevent double-reporting. We only do
    # this for patterns that produce JWT-format values (Supabase key etc.) since
    # plain secrets and JWTs use completely different value formats.
    jwt_values = {jwt["value"] for jwt in results.get("jwts", []) if jwt.get("value")}
    if jwt_values:
        results["secrets"] = [
            s for s in results.get("secrets", [])
            if s.get("value", "") not in jwt_values
        ]

    # ── Live secret validation ────────────────────────────────────────────────
    validation_started = time.perf_counter()
    try:
        results["secrets"] = validate_secrets(results.get("secrets", []))
        live_count = sum(1 for s in results["secrets"] if s.get("validated"))
        _record_module_metric(results, "secret_validation", validation_started, live_secrets=live_count)
    except Exception:
        _record_module_metric(results, "secret_validation", validation_started, live_secrets=0)

    # ── JS bundle scan (React Native / Cordova / Capacitor) ───────────────────
    try:
        from aegis.static.frameworks import js_bundle_analyzer
        js_scan_root = str(scan_storage.scan_root(scan_id) / "apk_extract")
        js_out = js_bundle_analyzer.analyze_js_bundles(js_scan_root)
        if js_out.get("findings"):
            results["findings"].extend(js_out["findings"])
        if js_out.get("secrets"):
            results.setdefault("secrets", []).extend(js_out["secrets"])
        if js_out.get("framework", {}).get("type") and not results.get("framework", {}).get("type"):
            results["framework"] = js_out["framework"]
        results["js_bundles"] = js_out.get("bundles", [])
    except Exception:
        pass

    # ── Post-JS-bundle cross-dedup: JS bundles may re-introduce JWT values ────
    # The primary cross-dedup ran before the JS bundle scan, so any JWTs found
    # in JS bundles (React Native, Cordova, Capacitor) may have been appended to
    # results["secrets"] again. Re-apply the dedup now.
    jwt_values_final = {jwt["value"] for jwt in results.get("jwts", []) if jwt.get("value")}
    if jwt_values_final:
        results["secrets"] = [
            s for s in results.get("secrets", [])
            if s.get("value", "") not in jwt_values_final
        ]

    # ── Phase 1.4: Secret Intelligence Engine — multi-stage validation of every
    # detected secret (type/provider, format/checksum/entropy, false-positive
    # detection, status). MUST run BEFORE secret_intel masking so it sees raw
    # values; it stores only derived, non-sensitive signals. Additive only;
    # never suppresses or re-severities. Deterministic, network-free. ──
    try:
        from aegis.assessment.secrets import quality as secret_intelligence
        secret_intelligence.annotate(results)
    except Exception:
        log.exception("[secret_intelligence] failed; secrets left without intelligence metadata")
    # ── Phase 9.1: secret intelligence foundation (canonical model + masking) ──
    # Runs AFTER all secret producers + legacy validation + JWT/JS dedup so it is
    # the single choke point that masks raw values before serialization. Additive
    # and network-free; partitions results["secrets"] and builds secrets_summary.
    try:
        from aegis.assessment.secrets import normalization as secret_intel
        secret_intel.process_secrets(results, results.get("app_info", {}).get("package", ""))
    except Exception:
        log.exception("[secret_intel] failed; leaving secrets unprocessed")

    # ── Severity summary ──────────────────────────────────────────────────────
    finalize_started = time.perf_counter()
    log.info(f"[{scan_id}] stage=finalize start")
    _apply_finding_validation_layer(results)
    # sort_findings normalizes severity in-place before sorting. Recompute the
    # summary AFTER validation layer runs so counts and findings always match.
    # ── Phase 1.95: Finding Fusion Engine — collapse multi-engine duplicates into
    # ONE canonical finding "Detected By" all of them, with full provenance + a
    # multi-engine agreement signal. Supersets the old exact-key dedupe: it also
    # unifies cross-engine equivalents (different rule ids / small line drift) from
    # Aegis Droid Native + APKLeaks today and any future engine. Runs BEFORE the
    # Confidence Engine so agreement feeds confidence. Deterministic, additive. ──
    try:
        from aegis.correlation import fusion
        fusion.fuse(results, platform="android")
    except Exception:
        log.exception("[fusion] failed; falling back to exact-key dedupe")
        results["findings"] = dedupe_findings(results["findings"])
    # ── Phase 0/1: canonical normalization + ownership (additive, non-destructive) ──
    _app_pkg = results.get("app_info", {}).get("package", "")
    finding_model.canonicalize_findings(results["findings"], _app_pkg)
    # ── Phase 6 Task 6: manifest evidence enforcement (drop unproven manifest findings) ──
    results["findings"], results["manifest_evidence_stats"] = finding_model.enforce_manifest_evidence(
        results["findings"], scan_id, results.get("manifest_xml", ""),
    )
    # ── Attack-chain correlation HINTS only ──────────────────────────────────
    # The legacy synthesizer is demoted to a correlation-hint feeder: it produces
    # results["_chain_data"] (still consumed by posture exploitability, the attack
    # graph and pentest hints) but NO LONGER injects first-class chain findings and
    # NO LONGER sets quick_summary.attack_chain. The displayed chains — findings
    # list, PDF section, dashboard, AI context — all come from the v2 engine below,
    # via attack_chains.annotate_findings, so one engine drives every surface.
    results["_chain_data"] = synthesize_attack_chains(results)
    results["ownership_metrics"] = finding_model.emit_diagnostics(
        results["findings"], platform="android", app_package=_app_pkg,
    )
    # ── Phase 2: finding inventory & noise analysis (internal diagnostics) ──
    results["finding_diagnostics"] = finding_model.build_finding_diagnostics(results["findings"])
    finding_model.log_finding_analysis(results["finding_diagnostics"], platform="android")
    # ── Cross-section noise scrub (endpoints / IPs / binary-dump evidence) ──
    results["scrub_stats"] = finding_model.scrub_noise(results)
    # ── Phase 5: source resolution validation (before refine so confidence sees it) ──
    results["source_resolution_stats"] = finding_model.validate_source_resolution(
        results["findings"], scan_id, results.get("manifest_xml", ""),
    )
    # ── Phase 3: signal quality — library filtering, confidence, dedup, FP suppression ──
    _kept, _suppressed, _quality_stats = finding_model.refine_findings(
        results["findings"], app_package=_app_pkg, platform="android",
    )
    results["findings"] = _kept
    results["suppressed_findings"] = _suppressed
    results["finding_quality_stats"] = _quality_stats
    # ── Phase K: executive security summary (raw → high-signal funnel) ──
    results["executive_summary"] = finding_model.build_executive_summary(_quality_stats, _suppressed)
    finding_model.log_quality_stats(_quality_stats, platform="android")
    # ── Phase 5.4: per-finding quality report ──
    results["finding_quality_report"] = finding_model.build_finding_quality_report(_kept)
    finding_model.log_finding_quality_report(results["finding_quality_report"], platform="android")
    # Normalize severities before posture/reachability read them.
    results["findings"] = sort_findings(results["findings"])
    # ── Phase C/F/H: attack surface inventory, exploitability, attack graph ──
    # Runs before _build_quick_summary (which consumes results["_chain_data"]).
    posture_analyzer.analyze_posture(results)
    # ── Phase 7 Task 1/2: reachability + attack-path generation. Needs the
    # exploitability + chain data posture produced; may adjust severity. ──
    reachability_engine.analyze_reachability(results)
    # ── Phase 7.5: trust framework — evidence quality, reachability confidence,
    # resolution coverage scores, and the overall trust score. ──
    trust_engine.annotate_trust(results)
    # ── Phase 7 Task 5: prioritize by reachability → exploitability → severity ──
    results["findings"] = sort_findings_by_priority(results["findings"])
    # Attack-chain findings always lead the list (before normal findings).
    _ac = [f for f in results["findings"] if f.get("is_attack_chain")]
    if _ac:
        results["findings"] = _ac + [f for f in results["findings"] if not f.get("is_attack_chain")]
    # Severity influence (reachability) changed severities — recompute summary.
    results["severity_summary"] = compute_severity_summary(results["findings"])
    # ── Phase 1.9: secret→finding intelligence bridge — mirror MASKED APKLeaks
    # secrets into results["findings"] so they traverse ownership → confidence →
    # evidence → triage → attack chains → bug-bounty. Placed AFTER severity_summary
    # so the bridged copies are never double-counted in the user-facing severity
    # counts, and AFTER masking so no raw value can enter the findings stream.
    # reconcile_bridged_findings() (after bug-bounty) copies the enrichment back
    # onto the secret and REMOVES these copies, so they never display twice. ──
    try:
        from aegis.static.secrets.sources import fusion as _ds_fusion
        _ds_fusion.bridge_secrets_to_findings(results, platform="android")
    except Exception:
        log.exception("[detection_sources] secret->finding bridge failed")
    # ── Phase 1.2: Ownership Engine — enrich every finding with ownership
    # metadata (owner_type/name/confidence/reason/…). Additive only: it writes
    # new owner_* keys and never touches existing finding data, so reports/UI are
    # unaffected. Deterministic, no network. ──
    try:
        from aegis.assessment import ownership
        ownership.annotate(results)
    except Exception:
        log.exception("[ownership] failed; findings left without ownership metadata")
    # Fix 2: now that ownership is attached, demote library/framework-owned generic
    # code-pattern findings (e.g. addJavascriptInterface inside io.flutter.plugins) to
    # INFO library-noise unless they carry app-owned reachability. Only library owners
    # are affected; APPLICATION / UNKNOWN keep their severity.
    try:
        finding_model.demote_library_code_findings(results)
    except Exception:
        log.exception("[library_noise] demotion failed")
    # ── Phase 1.3: Confidence Engine — explainable per-finding confidence
    # (detection/ownership/evidence/context/exploitability/overall). Additive
    # only; reads owner_* from the Ownership Engine above. Never changes severity,
    # the legacy confidence/confidence_score, suppression, reports or UI. ──
    try:
        from aegis.assessment import confidence
        confidence.annotate(results)
    except Exception:
        log.exception("[confidence] failed; findings left without confidence metadata")
    # ── Phase 1.5: Unified Evidence Intelligence Engine — attach a structured
    # evidence_bundle (typed items, quality, verification, reproduction,
    # correlation, data-flow, hash) to every finding. Additive only; summarizes
    # ownership/confidence metadata so it runs after them. Deterministic. ──
    try:
        from aegis.assessment import evidence
        evidence.annotate(results)
    except Exception:
        log.exception("[evidence] failed; findings left without structured evidence")
    # ── Phase 1.6: Intelligent Finding Triage — assign every finding an
    # explainable triage decision + visibility recommendation by reasoning over
    # ownership/confidence/evidence/secret intelligence. Additive and
    # NON-DESTRUCTIVE: nothing is deleted or hidden here (reports/UI act on
    # triage.visibility). The final quality gate before Attack Chain v2. ──
    try:
        from aegis.assessment import triage
        triage.annotate(results)
    except Exception:
        log.exception("[triage] failed; findings left without triage decisions")
    # ── Phase 1.96/1.97: Intelligent Evidence Selection + Report Accuracy — pick the
    # strongest, most application-relevant primary proof per finding (demoting AndroidX
    # / GMS / generated / framework files; preferring the manifest for declaration-
    # driven findings), stamp the unified evidence_view every renderer consumes, and
    # promote the chosen primary into the legacy location fields so all surfaces show
    # the correct file. Runs BEFORE attack chains so chains reference the corrected
    # primaries; ownership/confidence/evidence/reachability are already present. ──
    try:
        from aegis.assessment.evidence import selection as evidence_selection
        evidence_selection.annotate(results, platform="android")
    except Exception:
        log.exception("[evidence_selection] failed; findings left without proof selection")
    from aegis.static.android import hardening_analyzer
    hardening_started = time.perf_counter()
    results["hardening_assessment"] = hardening_analyzer.analyze(apktool_dir, corpus=corpus, results=results)
    _record_module_metric(results, "hardening_assessment", hardening_started,
                          status=results["hardening_assessment"]["status"])
    # ── Security Control Resolution — decide ONCE, from positive evidence, whether
    # each defensive control (pinning, cleartext, root/frida/attestation detection,
    # obfuscation, FLAG_SECURE) is present. Attack chains, MASVS coverage and the
    # security score all read this instead of substring-matching finding text, so a
    # "No Certificate Pinning" finding can never mark pinning present. Runs after all
    # findings exist and before the first consumer. Additive: results['security_controls'].
    try:
        from aegis.assessment.risk import security_controls
        results["security_controls"] = security_controls.resolve(results)
    except Exception:
        log.exception("[security_controls] failed; consumers will resolve on demand")
    # ── Phase 1.7: Attack Chain Engine v2 — build realistic, evidence-backed,
    # explainable attacker journeys from the triaged findings + attack surface
    # (SAFE CHAINING: framework noise / suppressed / FP secrets / generated code
    # are never required links). Additive: writes results['attack_chains_v2'];
    # the legacy chain output, findings, severity, reports and UI are untouched. ──
    try:
        from aegis.correlation import attack_chains
        attack_chains.annotate(results)
        # Project v2 chains onto the findings list: mark participating findings
        # (in_attack_chain) and prepend one first-class finding per chain, carrying
        # v2's COMPUTED confidence. This is what makes the findings list and the PDF
        # chain section reference the same (v2) chains instead of the legacy engine.
        _n_chain_findings = attack_chains.annotate_findings(results)
        if _n_chain_findings:
            finding_model.canonicalize_findings(
                [f for f in results["findings"] if f.get("is_attack_chain")], _app_pkg)
        results["chain_assessment_status"] = "completed"
    except Exception:
        results["chain_assessment_status"] = "failed"
        log.exception("[attack_chains_v2] failed; no v2 chains emitted")
    # ── Phase 1.8: Bug Bounty Intelligence — reportability guidance for every
    # finding AND attack chain (score/state/research-value/effort/impact/next-step)
    # from all prior engines. Additive guidance only; nothing is modified or
    # removed. The final intelligence layer. Deterministic. ──
    try:
        from aegis.assessment import bug_bounty
        bug_bounty.annotate(results)
    except Exception:
        log.exception("[bug_bounty] failed; no reportability guidance emitted")
    # ── Phase 1.9: reconcile the secret→finding bridge — copy the intelligence the
    # engines computed (ownership/confidence/evidence/triage/bug-bounty/chain
    # membership) back onto the linked secret, then REMOVE the bridged copies from
    # results["findings"]. After this the same secret is shown once (Secrets view),
    # carries its full intelligence, and never appears as a duplicate finding in the
    # UI / PDF / HTML / JSON / dashboard. Runs before analyst/MASVS/workspaces/
    # quick-summary/score so none of them see the bridged copies. ──
    try:
        from aegis.static.secrets.sources import fusion as _ds_fusion
        _ds_fusion.reconcile_bridged_findings(results)
    except Exception:
        log.exception("[detection_sources] bridge reconcile failed")
    # Selection and chain projection can change both the locations and the final finding set.
    trust_engine.refresh_trust_summary(results)
    if results.get("chain_assessment_status") == "completed":
        posture_analyzer.refresh_exploitability(results)
    else:
        results.setdefault("trust_score", {})["partial"] = True
        results.setdefault("exploitability_score", {})["partial"] = True
    # ── Phase 10: analyst & remediation intelligence (deterministic, no LLM/network) ──
    try:
        from aegis.reporting.projections import analyst_intel
        analyst_intel.annotate(results)
    except Exception:
        log.exception("[analyst_intel] failed; findings left without explanations")
    # ── Phase 11: MASVS coverage intelligence (deterministic, no network) ──
    try:
        from aegis.assessment.risk import masvs_intel
        masvs_intel.annotate(results)
    except Exception:
        log.exception("[masvs_intel] failed; no MASVS coverage emitted")
    # ── Phase 11.75: analyst workspaces + evidence intelligence (additive) ──
    try:
        from aegis.reporting.projections import workspaces
        workspaces.annotate(results)
    except Exception:
        log.exception("[workspaces] failed; workspace structures not emitted")
    # ── Phase 2.3: Source / Security Explorer overlay — projects the finalized
    # findings/secrets/IPs into file_index + security_index for the explorer UI.
    # Reuses existing metadata only (no extraction). Additive. ──
    try:
        from aegis.artifacts import explorer as source_explorer
        source_explorer.annotate(results)
    except Exception:
        log.exception("[source_explorer] overlay failed; explorer metadata not emitted")
    _build_quick_summary(results)
    _record_module_metric(results, "finalize_results", finalize_started, finding_count=len(results.get("findings", [])))

    # ── Security Score ────────────────────────────────────────────────────────
    score_started = time.perf_counter()
    results["score"] = calculate_score(results)
    _record_module_metric(results, "security_scoring", score_started, score=results.get("score", {}).get("score"))

    # ── Phase 11.95: audience-targeted report summaries (CISO + developer) ──
    # Reuse-only rollups; must run AFTER scoring + masvs_intel so they read the
    # final score, severity summary, masvs maturity and attack chains.
    try:
        from aegis.reporting import report_summaries
        report_summaries.annotate(results)
    except Exception:
        log.exception("[report_summaries] failed; executive summaries not emitted")

    results["scan_metrics"]["summary"]["total_duration_ms"] = int((time.perf_counter() - overall_started) * 1000)
    results["scan_metrics"]["summary"]["module_count"] = len(results.get("scan_metrics", {}).get("modules", {}))

    # RUN 33 — defensive: drop the transient class inventory if the tracker pass never popped it
    # (e.g. an early error skipped line ~845), so 6k class names never bloat the serialized report.
    results.pop("_dex_classes", None)

    _stage(scan_id, "finalize", finalize_started)
    return results
