"""Static analysis orchestration; detector implementations live in engines."""
def analyze_apk(apk_path: str, scan_id: str, filename: str,
                jadx_dir: str = None, apktool_dir: str = None, *, use_semgrep: bool = True) -> dict:
    # Resolve established engine helpers at call time to preserve compatibility and avoid cycles.
    from aegis.static.android.android_analyzer import ANDROGUARD; from aegis.static.android.android_analyzer import AndroAPK; from aegis.static.android.android_analyzer import Path; from aegis.static.android.android_analyzer import SourceCorpus; from aegis.static.android.android_analyzer import ThreadPoolExecutor; from aegis.static.android.android_analyzer import _analyze_components; from aegis.static.android.android_analyzer import _analyze_network_security_config; from aegis.static.android.android_analyzer import _analyze_permissions; from aegis.static.android.android_analyzer import _build_behavior_findings; from aegis.static.android.android_analyzer import _check_apk_protections; from aegis.static.android.android_analyzer import _detect_framework; from aegis.static.android.android_analyzer import _detect_sdks; from aegis.static.android.android_analyzer import _extract_endpoints; from aegis.static.android.android_analyzer import _meta_finding; from aegis.static.android.android_analyzer import _parse_manifest; from aegis.static.android.android_analyzer import _persist_decoded_manifest; from aegis.static.android.android_analyzer import _persist_decoded_resource_strings; from aegis.static.android.android_analyzer import _persist_extraction; from aegis.static.android.android_analyzer import _record_module_metric; from aegis.static.android.android_analyzer import _scan_dex_strings; from aegis.static.android.android_analyzer import _scan_precise_source_secrets; from aegis.static.android.android_analyzer import _stage; from aegis.static.android.android_analyzer import _timed_value; from aegis.static.android.android_analyzer import analyze_android_apis; from aegis.static.android.android_analyzer import analyze_elf_binaries; from aegis.static.android.android_analyzer import analyze_file_inventory; from aegis.static.android.android_analyzer import analyze_strings; from aegis.static.android.android_analyzer import cloud_config; from aegis.static.android.android_analyzer import datetime; from aegis.static.android.android_analyzer import detect_apkid_features; from aegis.static.android.android_analyzer import detect_obfuscation; from aegis.static.android.android_analyzer import extract_archive; from aegis.static.android.android_analyzer import extract_emails_from_app; from aegis.static.android.android_analyzer import flutter_analyzer; from aegis.static.android.android_analyzer import hashlib; from aegis.static.android.android_analyzer import log; from aegis.static.android.android_analyzer import make_file_evidence; from aegis.static.android.android_analyzer import network_intel; from aegis.static.android.android_analyzer import os; from aegis.static.android.android_analyzer import react_native_analyzer; from aegis.static.android.android_analyzer import refine_credential_logging_severity; from aegis.static.android.android_analyzer import refine_hardcoded_key_evidence; from aegis.static.android.android_analyzer import resolve_sql_raw_query_severity; from aegis.static.android.android_analyzer import run_android_sast; from aegis.static.android.android_analyzer import run_semgrep; from aegis.static.android.android_analyzer import run_taint_analysis; from aegis.static.android.android_analyzer import run_virustotal; from aegis.static.android.android_analyzer import scan_dependencies; from aegis.static.android.android_analyzer import scan_directory_for_jwts; from aegis.static.android.android_analyzer import scan_files_for_secrets; from aegis.static.android.android_analyzer import suppress_crypto_string_presence_duplicates; from aegis.static.android.android_analyzer import time
    overall_started = time.perf_counter()
    results = {
        "scan_id":          scan_id,
        "filename":         filename,
        "platform":         "android",
        "app_name":         Path(filename).stem,
        "app_info":         {},
        "findings":         [],
        "attack_surface":   {"activities": [], "services": [], "receivers": [], "providers": []},
        "secrets":          [],
        "endpoints":        [],
        "sdks":             [],
        "framework":        {"type": "native", "details": []},
        "permissions":      {"dangerous": [], "all": []},
        "severity_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "scan_time":        datetime.utcnow().isoformat() + "Z",
        "certificate":      {},
        "binaries":         [],
        "string_analysis":  {},
        "file_inventory":   {},
        "score":            {},
        "android_api":      {},
        "emails":           [],
        "apkid":            {},
        "trackers":         [],
        "malware_perms":    {},
        "domain_intel":     [],
        "manifest_xml":     "",
        "manifest_permissions": [],
        "manifest_security": {},
        "network_config":   {},
        "dependencies":     {},
        "sdk_secrets":      [],
        "behavior_analysis": [],
        "ips":              [],
        "jwts":             [],
        "taint_flows":      [],
        "virustotal":       {},
        "quick_summary":    {},
        "view_modes":       {},
        "scan_metrics":     {"modules": {}, "cache": {}, "summary": {}},
        "decompile_info":   {"jadx_dir": jadx_dir, "apktool_dir": apktool_dir, "tools_used": []},
    }
    preferred_source_dirs = [d for d in [jadx_dir, apktool_dir] if d and os.path.exists(d)]

    # Priority 1 — SourceCorpus: ONE walk + ONE read of the decompiled tree,
    # shared by every text analyzer below. Each analyzer keeps its own filtering,
    # so detections are unchanged; only the redundant filesystem I/O is removed.
    corpus = SourceCorpus()

    from aegis.artifacts.paths import temporary_workspace
    with temporary_workspace() as tmpdir:
        extract_started = time.perf_counter()
        # ── Extract APK ──────────────────────────────────────────────────────
        log.info(f"[{scan_id}] stage=apk_extract start")
        extract_archive(apk_path, tmpdir)

        # ── Persist extraction for code viewer (so viewer works without jadx) ─
        try:
            retention = _persist_extraction(tmpdir, scan_id)
            if retention:
                retention = {key: value for key, value in retention.items() if key != "dest"}
        except OSError as error:
            retention = {"status": "failed", "error": type(error).__name__}
        _record_module_metric(results, "apk_extraction", extract_started, retention=retention)
        _stage(scan_id, "apk_extract", extract_started)

        # ── App hash ─────────────────────────────────────────────────────────
        hash_started = time.perf_counter()
        with open(apk_path, "rb") as f:
            data = f.read()
            results["app_info"]["sha256"] = hashlib.sha256(data).hexdigest()
            results["app_info"]["md5"]    = hashlib.md5(data).hexdigest()
            results["app_info"]["size_mb"] = round(len(data) / (1024 * 1024), 2)
        _record_module_metric(results, "package_hashing", hash_started)

        # ── Androguard analysis ───────────────────────────────────────────────
        manifest_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=manifest_analysis start")
        apk = None
        if ANDROGUARD:
            try:
                apk = AndroAPK(apk_path)
                _parse_manifest(apk, results)
                _analyze_permissions(apk, results)
                _analyze_components(apk, tmpdir, results)
                _detect_sdks(apk, tmpdir, results)
            except Exception as e:
                results["findings"].append(_meta_finding(f"Manifest parse partial: {e}"))
        else:
            results["findings"].append(_meta_finding("androguard not available — manifest analysis skipped"))

        # ── Persist a decoded manifest for the source viewer ──────────────────
        # Guarantees View Code shows readable XML (never the compiled binary
        # AXML in apk_extract) even when apktool failed or timed out.
        _persist_decoded_manifest(scan_id, results)

        # ── Persist decoded resources.arsc string values for the secret walk ──
        # String resources (res/values/strings.xml) are where Android apps embed
        # Cognito pool ids, Firebase/API config, etc. — but they live ONLY in the
        # compiled resources.arsc. jadx runs with --no-res and apktool's resource
        # decoder can throw on some APKs, leaving NO decoded strings.xml, so those
        # values never reach the unified secret walk (which scans jadx+apktool).
        # androguard (already loaded) reconstructs them exactly like MobSF does;
        # we write them to the canonical apktool/res/values/strings.xml location
        # the walk already scans — only when apktool didn't produce one itself.
        arsc_dir = _persist_decoded_resource_strings(scan_id, apk)
        if arsc_dir and arsc_dir not in preferred_source_dirs:
            preferred_source_dirs.append(arsc_dir)

        # ── Framework detection ───────────────────────────────────────────────
        _record_module_metric(results, "manifest_analysis", manifest_started, components=sum(len(results["attack_surface"].get(key, [])) for key in ("activities", "services", "receivers", "providers")))
        _stage(scan_id, "manifest_analysis", manifest_started)
        framework_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=framework_detect start")
        _detect_framework(tmpdir, results)
        _record_module_metric(results, "framework_detection", framework_started, framework=results.get("framework", {}).get("type"))
        _stage(scan_id, "framework_detect", framework_started)

        # ── Secrets scan ──────────────────────────────────────────────────────
        secrets_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=secrets start")
        if preferred_source_dirs:
            # Phase 1.9: single combined walk (Aegis Droid Native + APKLeaks) sets
            # results["secrets"] (native) and fuses APKLeaks secrets/findings/endpoints.
            _scan_precise_source_secrets(results, preferred_source_dirs, corpus=corpus)
        else:
            results["secrets"] = scan_files_for_secrets(tmpdir)
            # Only fall back to raw DEX strings when JADX source is unavailable.
            _scan_dex_strings(tmpdir, results)
            # No-JADX fallback: native uses the legacy text scanner above, so run
            # the APKLeaks slice as one additional ev walk over the extract dir.
            try:
                from aegis.static.secrets import sources as detection_sources
                detection_sources.run_detection_sources(results, [tmpdir], platform="android")
            except Exception:
                log.exception("[detection_sources] APKLeaks fallback scan failed")
        if results.get("sdk_secrets"):
            results["secrets"].extend(results["sdk_secrets"])
        from aegis.static.secrets.sources.trufflehog_adapter import run_into as run_trufflehog
        run_trufflehog(results, [*preferred_source_dirs, tmpdir])
        _record_module_metric(results, "secret_detection", secrets_started, findings=len(results.get("secrets", [])))
        _stage(scan_id, "secrets", secrets_started)

        # ── Endpoint extraction ───────────────────────────────────────────────
        resource_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=resource_scan start")
        _extract_endpoints(tmpdir, results, preferred_source_dirs, corpus=corpus)

        # ── Network security config ───────────────────────────────────────────
        _analyze_network_security_config(tmpdir, results)

        # ── React Native Security Intelligence (Phase 2.2) ────────────────────
        # First-class sub-analyzer (replaces the old inline _analyze_rn_bundle),
        # mirroring Flutter: RN-idiomatic findings (native bridge / storage / network /
        # deep links / env) + canonical secrets/endpoints into the EXISTING streams.
        if results["framework"]["type"] == "react_native":
            try:
                rn_roots = (preferred_source_dirs[:] or []) + [tmpdir]
                react_native_analyzer.analyze(rn_roots, results, platform="android")
            except Exception:
                log.exception("[react_native] analysis failed; continuing without RN findings")
        # ── Flutter Security Intelligence (Phase 2.1) ─────────────────────────
        # Gated on the existing framework detection — mirrors the RN sub-analyzer.
        # Contributes canonical findings/secrets/endpoints to the EXISTING streams,
        # which then flow through the unchanged finalize pipeline. Never raises.
        if results["framework"]["type"] == "flutter":
            try:
                flutter_roots = (preferred_source_dirs[:] or []) + [tmpdir]
                flutter_analyzer.analyze(flutter_roots, results, platform="android")
            except Exception:
                log.exception("[flutter] analysis failed; continuing without Flutter findings")
        _record_module_metric(results, "resource_analysis", resource_started, endpoints=len(results.get("endpoints", [])))
        _stage(scan_id, "resource_scan", resource_started)

        # ── Binary protection summary ─────────────────────────────────────────
        protection_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=binary_protections start")
        _check_apk_protections(tmpdir, results)
        _record_module_metric(results, "binary_protections", protection_started)
        _stage(scan_id, "binary_protections", protection_started)

        # ── NEW: SAST Code Analysis ───────────────────────────────────────────
        sast_roots = preferred_source_dirs[:] or [tmpdir]
        if results["framework"]["type"] == "react_native" and tmpdir not in sast_roots:
            sast_roots.append(tmpdir)
        code_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=sast start")
        run_android_sast(sast_roots, results, corpus=corpus)
        for finding in results.get("findings", []):
            if finding.get("rule_id") in {"android_no_root_detection", "android_frida_detection", "android_no_screenshot_prevention"}:
                finding["title"] = {
                    "android_no_root_detection": "Root-check indicator observed",
                    "android_frida_detection": "Instrumentation-related indicator observed",
                    "android_no_screenshot_prevention": "Screenshot-control reference observed",
                }[finding["rule_id"]]
                finding["description"] = "A source pattern matched. This does not establish execution or effective protection; review the code and App Protection Evidence."
        _record_module_metric(results, "code_scanning", code_started, sast_findings=len([finding for finding in results.get("findings", []) if finding.get("source") == "SAST" or finding.get("rule_id")]))
        _stage(scan_id, "sast", code_started)

        # ── Semgrep SAST (optional — requires semgrep on PATH) ────────────────
        semgrep_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=semgrep start")
        if use_semgrep:
            semgrep_metrics = run_semgrep(sast_roots, results)
        else:
            semgrep_metrics = {"ran": False, "execution_status": "skipped", "reason": "Skipped by user",
                               "finding_count": 0, "configs": [], "duration_ms": 0}
            results.setdefault("sast_engines", {})["Semgrep"] = {
                **semgrep_metrics, "findings": 0,
            }
        results["scan_options"] = {"use_semgrep": use_semgrep}
        _record_module_metric(
            results, "semgrep_sast", semgrep_started,
            ran=semgrep_metrics.get("ran"),
            execution_status=semgrep_metrics.get("execution_status"),
            reason=semgrep_metrics.get("reason"),
            findings=semgrep_metrics.get("finding_count", 0),
            error=semgrep_metrics.get("error"),
        )
        results["scan_metrics"]["semgrep"] = semgrep_metrics
        _stage(scan_id, "semgrep", semgrep_started)

        # ── Supply chain CVE lookup (OSV.dev) ────────────────────────────────
        osv_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=osv start")
        from aegis.integrations.policy import benchmark
        osv_metrics = scan_dependencies(sast_roots, results)
        _record_module_metric(
            results, "osv_scan", osv_started,
            execution_status=osv_metrics.get("execution_status"),
            deps=osv_metrics.get("dep_count", 0),
            vulns=osv_metrics.get("vuln_count", 0),
            error=osv_metrics.get("error"),
        )
        results["scan_metrics"]["osv"] = osv_metrics
        _stage(scan_id, "osv", osv_started)

        # ── Taint Analysis (Androguard DEX call-graph) ───────────────────────
        taint_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=taint start")
        try:
            taint_metrics = run_taint_analysis(str(apk_path), results)
            _record_module_metric(
                results, "taint_analysis", taint_started,
                ran=taint_metrics.get("ran"),
                execution_status=taint_metrics.get("execution_status"),
                reason=taint_metrics.get("reason"),
                flows=taint_metrics.get("flow_count", 0),
                error=taint_metrics.get("error"),
            )
            results["scan_metrics"]["taint"] = taint_metrics
        except Exception as _te:
            _record_module_metric(results, "taint_analysis", taint_started, error=str(_te))
            results.setdefault("taint_flows", [])
        _stage(scan_id, "taint", taint_started)

        # ── Raw-SQL severity reconciliation ──────────────────────────────────
        # Now that taint has run, decide android_sqlite_raw_query severity from
        # real evidence (taint reach or string-building), downgrade parameterized
        # queries to INFO, and drop the SAST finding where a taint SQLite finding
        # already represents the same sink (no double count).
        try:
            resolve_sql_raw_query_severity(results)
        except Exception:
            log.exception("[sast] raw-SQL severity reconciliation failed")

        # RUN 35 T2: repoint the hardcoded-encryption-key finding at the key string literal
        # (not the SecretKeySpec/Cipher usage line the greedy pattern lands on). Runs before
        # evidence_selection so the corrected location reaches every consumer.
        try:
            refine_hardcoded_key_evidence(results)
        except Exception:
            log.exception("[sast] hardcoded-key evidence repoint failed")

        # RUN 36: bump plaintext-credential logging above the generic Log.d LOW.
        try:
            refine_credential_logging_severity(results)
        except Exception:
            log.exception("[sast] credential-logging severity refinement failed")

        # ── VirusTotal hash lookup ────────────────────────────────────────────
        vt_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=virustotal start")
        try:
            vt_metrics = ({"ran": False, "execution_status": "skipped", "reason": "benchmark mode"}
                          if benchmark() else run_virustotal(str(apk_path), results))
            _record_module_metric(
                results, "virustotal", vt_started,
                ran=vt_metrics.get("ran"),
                verdict=vt_metrics.get("main_verdict"),
                error=vt_metrics.get("error"),
            )
            results["scan_metrics"]["virustotal"] = vt_metrics
        except Exception as _vt_err:
            _record_module_metric(results, "virustotal", vt_started, error=str(_vt_err))
            results.setdefault("virustotal", {})
        _stage(scan_id, "virustotal", vt_started)

        # ── NEW: String Analysis ──────────────────────────────────────────────
        extra_dirs = preferred_source_dirs[:]
        parallel_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=strings_parallel start")
        with ThreadPoolExecutor(max_workers=5) as pool:
            futures = {
                "string_analysis": pool.submit(_timed_value, "string_analysis", analyze_strings, tmpdir, "android", extra_dirs, corpus=corpus),
                "emails": pool.submit(_timed_value, "email_detection", extract_emails_from_app, tmpdir, apk_path, extra_dirs, corpus=corpus),
                "apkid": pool.submit(_timed_value, "apkid_detection", detect_apkid_features, tmpdir, corpus=corpus),
                "ips": pool.submit(_timed_value, "ip_detection", network_intel.extract_ips, tmpdir, extra_dirs, corpus=corpus),
                "_cloud_config_hits": pool.submit(_timed_value, "cloud_config_scan", cloud_config.scan, tmpdir, extra_dirs, corpus=corpus),
                "jwts": pool.submit(_timed_value, "jwt_detection", scan_directory_for_jwts, tmpdir, extra_dirs, corpus=corpus),
            }
            for key, future in futures.items():
                # Guarded: one noisy analyzer (e.g. IP scan on a pathological
                # smali blob) must not torch the whole parallel phase. Record
                # the error in metrics and seed an empty default for the key.
                try:
                    module_name, value, duration_ms = future.result(timeout=600)
                    results[key] = value
                    results["scan_metrics"]["modules"][module_name] = {
                        "duration_ms": duration_ms
                    }
                except Exception as _pe:
                    log.warning(f"[{scan_id}] parallel analyzer {key!r} failed: {_pe}")
                    results.setdefault(key, [])
                    results["scan_metrics"]["modules"][key] = {
                        "duration_ms": 0,
                        "error": str(_pe)[:200],
                    }
        results["scan_metrics"]["summary"]["parallel_phase_ms"] = int((time.perf_counter() - parallel_started) * 1000)
        _stage(scan_id, "strings_parallel", parallel_started)

        # Drop string-presence crypto signals for files already covered by an
        # authoritative code_rules crypto finding (SAST ran above) — no double count.
        try:
            suppress_crypto_string_presence_duplicates(results)
        except Exception:
            log.exception("[string_analysis] crypto-presence dedupe failed")

        # ── Phase 1.99: Network Intelligence — enrich the raw IP hits (classify,
        # owner-attribute via the Ownership Engine, suppress noise, merge duplicates,
        # tag intelligence) BEFORE any downstream consumer (the public-IP finding
        # below, network_workspace, UI). Additive; never touches URL extraction. ──
        try:
            network_intel.annotate(results, platform="android")
        except Exception:
            log.exception("[network_intel] IP enrichment failed; raw IPs left as-is")

        # ── Phase 2.5.5: Cloud Configuration discovery — classify the raw cloud
        # config hits (Firebase/GCS buckets, project endpoints), attribute ownership,
        # and emit "Cloud Configuration" findings. Runs BEFORE Finding Fusion so the
        # findings traverse fusion → ownership → confidence → evidence like any other. ──
        try:
            cloud_config.annotate(results, platform="android")
        except Exception:
            log.exception("[cloud_config] cloud configuration discovery failed")

        # ── NEW: ELF/SO Binary Analysis ───────────────────────────────────────
        binaries_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=elf_binaries start")
        analyze_elf_binaries(tmpdir, results)
        _record_module_metric(results, "native_binary_analysis", binaries_started, libraries=len(results.get("binaries", [])))
        _stage(scan_id, "elf_binaries", binaries_started)

        # ── LIEF deep ELF scan (only if lief is installed) ────────────────────
        lief_started = time.perf_counter()
        log.info(f"[{scan_id}] stage=lief start")
        so_files: list[str] = []
        try:
            from aegis.static.native import lief_analyzer
            for root, _dirs, files in os.walk(tmpdir):
                for fn in files:
                    if fn.endswith(".so"):
                        so_files.append(os.path.join(root, fn))
                if len(so_files) >= 40:
                    break
            if lief_analyzer.available():
                # Parallel LIEF scan — each analyze_elf call is ~1–3s of pure
                # parsing + heuristics; serial at 30 files that's 30–90s. With
                # 6-way threading it drops to ~5–15s.
                # NOTE: ThreadPoolExecutor is imported at module scope — do NOT
                # re-import here or Python makes it a local binding and the
                # earlier usage in this function blows up with UnboundLocalError.
                from concurrent.futures import as_completed
                targets = so_files[:30]
                with ThreadPoolExecutor(max_workers=min(6, max(1, len(targets)))) as pool:
                    futs = [pool.submit(lief_analyzer.analyze_elf, so) for so in targets]
                    for fut in as_completed(futs):
                        try:
                            r = fut.result(timeout=60)
                        except Exception:
                            continue
                        for f in r.get("findings", []):
                            results["findings"].append(f)
        except Exception:
            pass
        _stage(scan_id, "lief", lief_started)

        # ── CVE mapping: native .so + Maven (AAR) packages ────────────────────
        try:
            from aegis.static.dependencies import cve_mapper
            if cve_mapper.available():
                cve_started = time.perf_counter()
                log.info(f"[{scan_id}] stage=cve_mapping start")
                native_out = cve_mapper.analyze_native_libs(so_files) if so_files else None
                maven_comps = cve_mapper.scan_maven_packages(tmpdir)
                maven_out   = cve_mapper.analyze_packages(maven_comps) if maven_comps else None
                merged      = cve_mapper.merge_cve_results(native_out, maven_out)
                if merged.get("findings"):
                    results["findings"].extend(merged["findings"])
                results["components"] = merged.get("components", [])
                results["cve_stats"]  = merged.get("stats", {})
                _record_module_metric(
                    results, "cve_mapping", cve_started,
                    execution_status="skipped" if benchmark() else None,
                    reason="Local inventory only, advisory lookups disabled" if benchmark() else None,
                    components=len(results["components"]),
                    cves=len(merged.get("findings", [])),
                    kev=merged.get("stats", {}).get("kev_matched", 0),
                )
                _stage(scan_id, "cve_mapping", cve_started)
        except Exception as _e:
            log.debug(f"cve mapping failed: {_e}")

        # ── NEW: Obfuscation Detection ────────────────────────────────────────
        obfuscation_started = time.perf_counter()
        detect_obfuscation(tmpdir, results)
        _record_module_metric(results, "obfuscation_detection", obfuscation_started)

        # ── NEW: File Inventory ───────────────────────────────────────────────
        inventory_started = time.perf_counter()
        analyze_file_inventory(apk_path, results)
        _record_module_metric(results, "file_inventory", inventory_started)

        # ── NEW: Android API Analysis ─────────────────────────────────────────
        api_started = time.perf_counter()
        analyze_android_apis(tmpdir, results, source_dirs=preferred_source_dirs, corpus=corpus)
        _build_behavior_findings(results)
        _record_module_metric(results, "api_behavior_analysis", api_started, categories=len(results.get("android_api", {})))

        # ── NEW: Email Extraction ─────────────────────────────────────────────

        # ── NEW: APKiD-style Detection ────────────────────────────────────────

        # ── Evidence: IP Detection ────────────────────────────────────────────

        # Add high-severity IP findings
        public_ips = [ip for ip in results["ips"] if ip["type"] == "public"]
        if public_ips:
            public_ip_evidence = [
                make_file_evidence(ip["file_path"], ip.get("line", 0), ip.get("snippet", ""))
                for ip in public_ips
                if ip.get("file_path")
            ]
            results["findings"].append({
                "rule_id":           "hardcoded_public_ips",
                "title":             f"Hardcoded Public IP Addresses ({len(public_ips)} found)",
                "severity":          "low",
                "category":          "Configuration",
                "description":       f"Public IP addresses hardcoded in app: {', '.join(set(ip['ip'] for ip in public_ips[:5]))}. May expose infrastructure.",
                "recommendation":    "Use domain names instead of IP addresses. Remove dev/test server references.",
                "file_path":         public_ips[0]["file_path"] if public_ips else "",
                "line":              public_ips[0]["line"] if public_ips else 0,
                "snippet":           public_ips[0]["snippet"] if public_ips else "",
                "file_evidence":     public_ip_evidence,
                "confidence":        85,
                "exploitability":    25,
                "validation_status": "validated",
                "source":            "IP_SCANNER",
                "cwe":               "CWE-547",
                "masvs":             "MASVS-CODE-4",
                "owasp":             "M8",
                "files":             list(set(ip["file_path"] for ip in public_ips)),
                "file_count":        len(public_ip_evidence),
            })

        # ── Evidence: JWT Detection ───────────────────────────────────────────
        for jwt in results["jwts"]:
            results["findings"].append({
                "rule_id":           "hardcoded_jwt_token",
                "title":             "Hardcoded JWT Token",
                "severity":          "high",
                "category":          "Auth Token",
                "description":       "A hardcoded JWT token is embedded in the app. This may allow authentication as the associated user/service without credentials.",
                "impact":            "Attacker can reuse this token for unauthorized API access until it expires.",
                "recommendation":    "Invalidate this token immediately. Never hardcode auth tokens in client apps.",
                "poc":               f"# Decode JWT header/payload (no signature verification):\nimport base64, json\ntoken = \"{jwt['value'][:50]}...\"\nparts = token.split('.')\nprint(json.loads(base64.b64decode(parts[1] + '==').decode()))",
                "file_path":         jwt["file_path"],
                "line":              jwt["line"],
                "snippet":           jwt["snippet"],
                "code_context":      jwt["code_context"],
                "file_evidence":     jwt.get("file_evidence") or [make_file_evidence(jwt["file_path"], jwt.get("line", 0), jwt.get("snippet", ""))],
                "confidence":        90,
                "exploitability":    80,
                "validation_status": "validated",
                "source":            "JWT_SCANNER",
                "cwe":               "CWE-798",
                "masvs":             "MASVS-CRYPTO-2",
                "owasp":             "M1",
                "value":             jwt["value"],
                "files":             [jwt["file_path"]] if jwt.get("file_path") else [],
                "file_count":        1 if jwt.get("file_path") else 0,
            })

        # ── Evidence: Enhanced Secret Scanning (jadx+apktool output) ──────────
    # ── NEW: Certificate Analysis (done outside tmpdir) ───────────────────────
    from aegis.scans.finalize import finalize_results
    return finalize_results(results, scan_id, apk_path, apktool_dir, corpus, overall_started)
