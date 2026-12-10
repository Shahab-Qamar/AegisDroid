export interface VirusTotalReport {
  hash?: string; filename?: string; verdict?: string; malicious?: number; suspicious?: number;
  detection_ratio?: string; last_analysis_date?: string; threat_label?: string; family?: string;
  error?: string; permalink?: string;
  engines?: { engine?: string; category?: string; result?: string }[];
}
type ManifestFlag = boolean | string | { state?: string | boolean; value?: string | boolean; status?: string; severity?: string; reason?: string }

// Optional saved-result metadata; compile-time contracts do not validate server JSON.
export interface SavedResultMetadata {
  "app_info"?: {
    sha256?: string
    md5?: string
    size_mb?: number
    package?: string
    app_name?: string
    version?: string
    bundle_version?: string
    debuggable?: boolean
    allow_backup?: ManifestFlag; allowBackup?: ManifestFlag;
    uses_cleartext_traffic?: ManifestFlag; usesCleartextTraffic?: ManifestFlag;
    version_name?: string
    version_code?: string
    min_sdk?: string
    target_sdk?: string
    main_activity?: string
    icon_data?: string
    icon_path?: string
    icon_source?: string
    network_security_config_resource?: string
    manifest_metadata?: ({
      name?: string
      value?: string
    })[]
    package_hints?: (string)[]
  }
  "attack_surface"?: {
    activities?: ({
      name?: string
      short_name?: string
      exported?: boolean
      permission?: null | string
      permission_protection?: string
      read_permission?: null
      write_permission?: null
      authorities?: string
      actions?: (string)[]
      schemes?: (string)[]
      hosts?: (string)[]
      deeplinks?: (string)[]
      deep_links?: ({
        scheme?: string
        host?: string
        port?: string
        path?: string
        path_kind?: string
        browsable?: boolean
        auto_verify?: boolean
        app_link?: boolean
        verified?: boolean
        custom_scheme?: boolean
      })[]
      browsable?: boolean
      is_launcher?: boolean
    })[]
    services?: ({
      name?: string
      short_name?: string
      exported?: boolean
      permission?: null | string
      permission_protection?: string
      read_permission?: null
      write_permission?: null
      authorities?: string
      actions?: (string)[]
      schemes?: (unknown)[]
      hosts?: (unknown)[]
      deeplinks?: (unknown)[]
      deep_links?: (unknown)[]
      browsable?: boolean
      is_launcher?: boolean
    })[]
    receivers?: ({
      name?: string
      short_name?: string
      exported?: boolean
      permission?: null | string
      permission_protection?: string
      read_permission?: null
      write_permission?: null
      authorities?: string
      actions?: (string)[]
      schemes?: (unknown)[]
      hosts?: (unknown)[]
      deeplinks?: (unknown)[]
      deep_links?: (unknown)[]
      browsable?: boolean
      is_launcher?: boolean
    })[]
    providers?: ({
      name?: string
      short_name?: string
      exported?: boolean
      permission?: null
      permission_protection?: string
      read_permission?: null
      write_permission?: null
      authorities?: string
      actions?: (unknown)[]
      schemes?: (unknown)[]
      hosts?: (unknown)[]
      deeplinks?: (unknown)[]
      deep_links?: (unknown)[]
      browsable?: boolean
      is_launcher?: boolean
    })[]
  }
  "endpoints"?: (string)[]
  "sdks"?: ({
    name?: string
    package?: string
    category?: string
    severity?: string
    url?: string
  })[]
  "permissions"?: {
    dangerous?: ({
      permission?: string
      short_name?: string
      status?: string
      severity?: string
      description?: string
    })[]
    all?: (string)[]
    classified?: ({
      permission?: string
      short_name?: string
      status?: string
      severity?: string
      description?: string
    })[]
  }
  "severity_summary"?: {
    critical?: number
    high?: number
    medium?: number
    low?: number
    info?: number
  }
  "certificate"?: {
    parse_error?: string
    unavailable_reason?: string; md5?: string; md5_fingerprint?: string; sha1?: string; sha256?: string; sha512?: string; sha512_fingerprint?: string;
    schemes?: string[]; janus_risk?: boolean;
    available?: boolean
    subject?: {
      O?: string
      OU?: string
      CN?: string
      C?: string
    }
    issuer?: {
      O?: string
      OU?: string
      CN?: string
      C?: string
    }
    serial?: string
    valid_from?: string
    valid_to?: string
    expired?: boolean
    self_signed?: boolean
    debug_cert?: boolean
    signature_algo?: string
    key_type?: string
    key_size?: number
    sha1_fingerprint?: string
    sha256_fingerprint?: string
    scheme?: (string)[]
    security_overview?: {
      v1?: {
        enabled?: boolean
        label?: string
      }
      v2?: {
        enabled?: boolean
        label?: string
      }
      v3?: {
        enabled?: boolean
        label?: string
      }
      v4?: {
        enabled?: boolean
        label?: string
      }
      overall?: string
      overall_status?: string
      janus_risk?: boolean
    }
    origin?: string
  }
  "binaries"?: ({
    dangerous_imports?: string[];
    path?: string
    name?: string
    arch?: string
    elf_type?: string
    pie?: boolean
    nx?: boolean
    stack_canary?: boolean
    relro?: string
    rpath?: boolean
    fortify?: boolean
    fortify_functions?: (unknown)[]
    stripped?: boolean
    jni?: {
      static_methods?: (string)[]
      static_method_count?: number
      has_jni_onload?: boolean
      uses_register_natives?: boolean
      dynamic_registration?: boolean
    }
    architectures?: (string)[]
    abi_paths?: (string)[]
  })[]
  "string_analysis"?: Record<string, {
    severity?: string
    description?: string
    matches?: ({
      value?: string
      files?: (string)[]
    })[]
    count?: number
  }>
  "file_inventory"?: {
    total_files?: number
    suspicious?: ({
      file?: string
      reason?: string
      severity?: string
    })[]
  }
  "score"?: {
    score?: number
    grade?: string
    grade_label?: string
    grade_desc?: string
    risk?: string
    total_deducted?: number
    deductions?: {
      high?: {
        count?: number
        per_item?: number
        total?: number
        raw_total?: number
        capped?: boolean
        cap?: null
        curve?: string
        marginal_weights?: (number)[]
      }
      medium?: {
        count?: number
        per_item?: number
        total?: number
        raw_total?: number
        capped?: boolean
        cap?: null
        curve?: string
        marginal_weights?: (number)[]
      }
      low?: {
        count?: number
        per_item?: number
        total?: number
        raw_total?: number
        capped?: boolean
        cap?: null
        curve?: string
        marginal_weights?: (number)[]
      }
    }
    secret_deductions?: number
    bonuses?: (unknown)[]
    total_bonus?: number
    factors?: {
      attack_chains?: {
        count?: number
        status?: string
      }
      ssl_issues?: {
        count?: number
        status?: string
      }
      exported_components?: {
        count?: number
        status?: string
        score?: number
        rating?: string
      }
      secrets?: {
        count?: number
        status?: string
      }
      webview_risks?: {
        count?: number
        status?: string
      }
      certificates?: {
        count?: number
        status?: string
      }
      cleartext_traffic?: {
        count?: number
        status?: string
      }
      exploitability?: {
        score?: number
        rating?: string
      }
    }
    chain_penalty?: number
    grade_reason?: string
  }
  "android_api"?: Record<string, (string)[]>
  "emails"?: ({
    email?: string
    files?: (string)[]
  })[]
  "apkid"?: Record<string, {
    Compiler?: (string)[]
  }>
  "trackers"?: ({
    domain?: string;
    name?: string
    pkg?: string
    category?: string
    url?: string
    confidence?: string
    matched_class?: string
    match_surface?: string
    domain_observed?: boolean
    evidence?: ({
      type?: string
      value?: string
    })[]
    kind?: string
  })[]
  "malware_perms"?: {
    malware_permissions?: {
      matched?: (string)[]
      count?: number
      total?: number
    }
    common_malware_permissions?: {
      matched?: (string)[]
      count?: number
      total?: number
    }
  }
  "domain_intel"?: ({
    domain?: string
    ip?: null | string
    country?: null | string
    city?: null | string
    region?: null | string
    lat?: null | number
    lon?: null | number
    status?: string
    risk_flags?: (string)[]
    risk_score?: number
    reputation?: string
  })[]
  "manifest_xml"?: string
  "manifest_permissions"?: ({
    name?: string
    protection_level?: string
    raw_protection_level?: string
  })[]
  "manifest_security"?: {
    min_sdk?: number | string; target_sdk?: number | string;
    allow_backup?: ManifestFlag; allowBackup?: ManifestFlag;
    uses_cleartext_traffic?: ManifestFlag; usesCleartextTraffic?: ManifestFlag;
    debuggable?: ManifestFlag
  }
  "network_config"?: {
    unresolved_resource?: boolean | string;
    parse_error?: string;
    present?: boolean
    declared?: boolean
    resource?: string
    file?: string
    xml?: string
    resource_variants?: (string)[]
    assessment_status?: string
    base_config?: {
      cleartextTrafficPermitted?: boolean
      trust_anchors?: {
        system?: boolean
        user?: boolean
        custom_certs?: (unknown)[]
      }
      pin_set?: null
    }
    debug_overrides?: null
    domain_configs?: {
      domains?: string[]
      pin_set?: { expired?: boolean | null; pins?: { digest?: string; value?: string }[] } | null
    }[]
    summary?: {
      has_pinning?: boolean
      pinning_configured?: boolean
      user_ca_trusted?: boolean
      cleartext_global?: boolean
      cleartext_domains?: (unknown)[]
      pin_override?: boolean
      domain_count?: number
      pinned_domains?: string[];
      pinned_domain_count?: number
      scope_note?: string
    }
  }
  "dependencies"?: {
    deps?: (unknown)[]
    vulnerable?: (unknown)[]
    safe?: (unknown)[]
    total?: number
    queried?: number
  }
  "sdk_secrets"?: (unknown)[]
  "behavior_analysis"?: ({
    category?: string
    title?: string
    severity?: string
    description?: string
    files?: (string)[]
    file_count?: number
    app_owned_files?: (string)[]
    app_owned_file_count?: number
    framework_owned?: boolean
    owner_scope?: string
    cwe?: string
    masvs?: string
    owasp?: string
    prerequisite_met?: boolean
  })[]
  "ips"?: ({
    ip?: string
    type?: string
    priority?: string
    severity?: string
    confidence?: number
    confidence_label?: string
    validation_status?: string
    file_path?: string
    line?: number
    snippet?: string
    file_evidence?: ({
      path?: string
      lines?: (number)[]
      snippet?: string
    })[]
    version?: number
    classification?: string
    classification_label?: string
    owner_type?: string
    owner?: string
    owner_name?: string
    occurrences?: number
    merged_files?: (string)[]
    geo?: string; country?: string;
    intelligence?: (string)[]
    reason?: string
    confidence_reason?: string
    suppressed?: boolean
  })[]
  "jwts"?: (unknown)[]
  "taint_flows"?: ({
    file?: string; line?: number; call_site_count?: number; plain_summary?: string; why_it_matters?: string; source_explainer?: string; sink_explainer?: string;
    source?: string
    source_cat?: string
    sink?: string
    sink_cat?: string
    sink_sev?: string
    raw_sink_sev?: string
    risk?: string
    call_chain?: (string)[]
    class_name?: string
    method_name?: string
    owner_type?: string
  })[]
  "virustotal"?: {
    available?: boolean
    api_key_set?: boolean
    error?: string | null
    malicious?: number
    main?: VirusTotalReport | null
    dex_files?: VirusTotalReport[]
  }
  "quick_summary"?: {
    total_vulnerabilities?: number
    severity_counts?: {
      critical?: number
      high?: number
      medium?: number
      low?: number
      info?: number
    }
    key_critical_issues?: (string)[]
    highlight_count?: number
    secure_signals?: (string)[]
    attack_chain?: ({
      id?: string
      title?: string
      severity?: string
      impact?: string
      narrative?: string
      chain_confidence?: string
      overall_confidence?: number
      exploitability?: number
      reachability_proof?: string
      steps?: ({
        order?: number
        title?: string
        description?: string
        finding?: string
        evidence?: string
      })[]
      prerequisites?: (string)[]
    })[]
    pentest_hints?: (string)[]
    chain_count?: number
    chain_severity?: string
  }
  "view_modes"?: {
    quick?: {
      recommended_tabs?: (string)[]
    }
    detailed?: {
      recommended_tabs?: (string)[]
    }
  }
  "resource_id_classes"?: (string)[]
  "trufflehog"?: {
    available?: boolean
    execution_status?: string
    reason?: string
    verification?: string
    finding_count?: number
  }
  "endpoints_intel"?: ({
    url?: string
    evidence?: string
    owner_type?: null
    file?: string
  })[]
  "scan_options"?: {
    use_semgrep?: boolean
  }
  "sql_raw_query_resolution"?: {
    deduped_taint?: number
    taint_high?: number
    concat_high?: number
    downgraded_info?: number
  }
  "hardcoded_key_evidence_repoint"?: {
    repointed?: number
  }
  "credential_logging_resolution"?: {
    bumped?: number
  }
  "ip_intelligence"?: {
    version?: string
    total?: number
    visible?: number
    suppressed?: number
    by_classification?: {
      loopback?: number
      unspecified?: number
      public?: number
    }
    public?: number
    private?: number
    ipv6?: number
    with_intelligence?: number
    platform?: string
  }
  "cloud_config"?: ({
    type?: string
    label?: string
    provider?: string
    value?: string
    project_id?: string
    severity?: string
    file_path?: string
    line?: number
    snippet?: string
    file_evidence?: ({
      path?: string
      lines?: (number)[]
      snippet?: string
    })[]
    occurrences?: number
    owner_type?: string
    owner_name?: string
  })[]
  "cloud_config_summary"?: {
    version?: string
    total?: number
    by_provider?: {
      Firebase?: number
    }
    by_type?: {
      FIREBASE_STORAGE_BUCKET?: number
    }
    platform?: string
  }
  "jni_surface"?: ({
    library?: string
    path?: string
    static_methods?: (string)[]
    static_method_count?: number
    has_jni_onload?: boolean
    uses_register_natives?: boolean
    dynamic_registration?: boolean
  })[]
  "components"?: (unknown)[]
  "cve_stats"?: {
    binaries_scanned?: number
    components_detected?: number
    cves_matched?: number
    kev_matched?: number
    source?: string
    lookup_completed?: number
    lookup_errors?: number
    kev_status?: string
    kev_error?: string
  }
  "android_api_evidence"?: Record<string, ({
    path?: string
    line?: number
    snippet?: string
  })[]>
  "android_api_stats"?: {
    unique_inputs?: number
    duplicate_content_skips?: number
  }
  "strings"?: {
    categories?: ({
      name?: string
      severity?: string
      description?: string
      count?: number
      matches?: ({
        value?: string
        masked?: boolean
        files?: (string)[]
      })[]
    })[]
    category_count?: number
    total_matches?: number
    masked_count?: number
    urls?: (string)[]
    ip_evidence?: ({
      ip?: string
      type?: string
      priority?: string
      severity?: string
      confidence?: number
      confidence_label?: string
      validation_status?: string
      file_path?: string
      line?: number
      snippet?: string
      file_evidence?: ({
        path?: string
        lines?: (number)[]
        snippet?: string
      })[]
      version?: number
      classification?: string
      classification_label?: string
      owner_type?: string
      owner?: string
      owner_name?: string
      occurrences?: number
      merged_files?: (string)[]
      geo?: string; country?: string;
    intelligence?: (string)[]
      reason?: string
      confidence_reason?: string
      suppressed?: boolean
    })[]
    ips?: (string)[]
    emails?: (string)[]
    emails_rejected?: number
    emails_rejected_sample?: (string)[]
  }
  "js_bundles"?: (unknown)[]
  "secret_intelligence_summary"?: {
    by_status?: Record<string, number>
    version?: string
  }
  "cloud_exposures"?: (unknown)[]
  "cloud_attack_paths"?: (unknown)[]
  "suppressed_cloud_attack_paths"?: (unknown)[]
  "suppressed_secrets"?: (Record<string, (string | {
    engine?: string
    rule_id?: string
    confidence?: number
  })[] | Record<string, (string | {
    id?: string
    name?: string
    weight?: number
    reason?: string
  })[] | Record<string, (string | {
    id?: string
    type?: string
    source?: string
    confidence?: number
    file_path?: string
    relative_path?: string
    line?: number
    column?: null
    end_line?: null | number
    end_column?: null
    snippet?: string
    decompiler_status?: string
    source_availability?: string
    generated_code?: boolean
    locator?: Record<string, unknown>
    metadata?: {
      secret_status?: string
      secret_type?: string
      provider?: string
    }
    from?: string
    to?: string
    relation?: string
    file?: string
    name?: string
    weight?: number
    reason?: string
  })[] | Record<string, (string)[] | boolean | null | number | string | {
    score?: number
    weight?: number
    factors?: (string)[]
    secret_status?: string
    secret_type?: string
    provider?: string
  }> | boolean | number | string> | boolean | null | number | string> | boolean | number | string>)[]
  "secrets_summary"?: {
    validated_secrets?: number
    invalid_secrets?: number
    high_risk_credentials?: number
    paired_credentials?: number
    unpaired_credentials?: number
    secrets_by_category?: ({
      category?: string
      count?: number
    })[]
    validation_candidates?: number
    paired_members_hidden?: number
    suppressed_sdk_secrets?: number
    low_confidence_suppressed?: number
    intelligence_fp_suppressed?: number
    dropped_no_evidence?: number
    deduplicated_secrets?: number
    total_application_secrets?: number
    providers?: (string)[]
    relationship_types?: (string)[]
    cloud_exposures?: number
    public_cloud_exposures?: number
    critical_exposures?: number
    exposure_confidence?: string
    exposure_types?: (unknown)[]
    cloud_attack_chains?: number
    critical_chains?: number
    chain_confidence?: string
    affected_providers?: (unknown)[]
  }
  "fusion_summary"?: {
    version?: string
    before?: number
    after?: number
    groups?: number
    merged?: number
    multi_engine?: number
    passthrough?: number
  }
  "manifest_evidence_stats"?: {
    checked?: number
    attached?: number
    dropped?: number
    examples?: ({
      title?: string
      line?: number
      snippet?: string
    })[]
  }
  "ownership_metrics"?: {
    total?: number
    APP?: number
    LIBRARY?: number
    SYSTEM?: number
    UNKNOWN?: number
  }
  "finding_diagnostics"?: {
    top_rules?: ({
      rule_id?: string
      title?: string
      severity?: string
      ownership?: string
      count?: number
    })[]
    ownership_breakdown?: {
      total?: number
      APP?: number
      LIBRARY?: number
      SYSTEM?: number
      UNKNOWN?: number
    }
    severity_breakdown?: {
      critical?: number
      high?: number
      medium?: number
      low?: number
      info?: number
    }
    rule_frequency?: Record<string, number>
    top_by_ownership?: {
      APP?: ({
        rule_id?: string
        title?: string
        severity?: string
        count?: number
      })[]
      LIBRARY?: ({
        rule_id?: string
        title?: string
        severity?: string
        count?: number
      })[]
      SYSTEM?: (unknown)[]
      UNKNOWN?: ({
        rule_id?: string
        title?: string
        severity?: string
        count?: number
      })[]
    }
  }
  "scrub_stats"?: {
    endpoints?: number
    ips?: number
    evidence_repathed?: number
  }
  "source_resolution_stats"?: {
    resolved?: number
    unresolved_claim?: number
    no_source?: number
  }
  "suppressed_findings"?: (Record<string, (string | {
    engine?: string
    rule_id?: string
    confidence?: number
    file_path?: string
    line?: number
    path?: string
    lines?: (number)[]
    snippet?: string
  })[] | Record<string, (string | {
    engine?: string
    rule_id?: string
    confidence?: number
    file_path?: string
    line?: null | number
    id?: string
    type?: string
    source?: string
    relative_path?: string
    column?: null
    end_line?: null | number
    end_column?: null
    snippet?: string
    decompiler_status?: string
    source_availability?: string
    generated_code?: boolean
    locator?: {
      package?: string
      source?: string
      sink?: string
      source_cat?: string
      sink_cat?: string
      caller?: string
      callee?: string
    }
    metadata?: Record<string, unknown>
    from?: string
    to?: string
    relation?: string
    file?: string
    name?: string
    weight?: number
    reason?: string
  })[] | Record<string, (string)[] | boolean | null | number | string | {
    score?: number
    weight?: number
    factors?: (string)[]
    package?: string
  }> | boolean | number | string> | boolean | null | number | string>)[]
  "finding_quality_stats"?: {
    raw_total?: number
    collapsed_duplicates?: number
    reclassified_controls?: number
    suppressed_count?: number
    kept_total?: number
    application_only_count?: number
    high_confidence_count?: number
    suppressed_library_count?: number
    library_findings_hidden?: number
    library_hidden_kept?: number
    library_hidden_suppressed?: number
    low_confidence_hidden?: number
    hidden_from_view?: number
    hidden_other?: number
    default_view_count?: number
    noise_reduction_pct?: number
    by_ownership_label?: {
      APPLICATION?: number
      JETPACK?: number
      FIREBASE?: number
      UNKNOWN?: number
      GOOGLE_SDK?: number
      ANDROID_FRAMEWORK?: number
      THIRD_PARTY_LIBRARY?: number
    }
    by_confidence_band?: {
      high?: number
    }
    by_signal_quality?: {
      HIGH?: number
      MEDIUM?: number
      LOW?: number
    }
    suppressed_reasons?: {
      low_value_taint_sink?: number
      hashcode_not_crypto?: number
      import_only_no_instantiation?: number
      framework_library_taint?: number
    }
  }
  "executive_summary"?: {
    raw_detections?: number
    duplicates_grouped?: number
    library_findings_hidden?: number
    false_positives_suppressed?: number
    low_value_flows_pruned?: number
    low_confidence_hidden?: number
    high_signal_findings?: number
    lines?: (string)[]
  }
  "finding_quality_report"?: ({
    finding_id?: string
    title?: string
    severity?: string
    ownership?: string
    confidence?: number
    source_resolvable?: boolean
    view_code_available?: boolean
    library_or_framework_owned?: boolean
    source_unavailable_reason?: string
  })[]
  "exported_component_inventory"?: {
    total?: number
    exported_total?: number
    by_type?: {
      activities?: {
        total?: number
        exported?: number
      }
      services?: {
        total?: number
        exported?: number
      }
      receivers?: {
        total?: number
        exported?: number
      }
      providers?: {
        total?: number
        exported?: number
      }
    }
    components?: ({
      name?: string
      short_name?: string
      type?: string
      exported?: boolean
      permission?: null | string
      permission_protection?: string
      browsable?: boolean
      schemes?: (string)[]
      deeplinks?: (string)[]
      actions?: (string)[]
      authorities?: string
      risk?: string
      reachable_without_permission?: boolean
    })[]
  }
  "high_risk_components"?: ({
    name?: string
    short_name?: string
    type?: string
    exported?: boolean
    permission?: null
    permission_protection?: string
    browsable?: boolean
    schemes?: (string)[]
    deeplinks?: (string)[]
    actions?: (string)[]
    authorities?: string
    risk?: string
    reachable_without_permission?: boolean
  })[]
  "deep_link_inventory"?: {
    total?: number
    schemes?: (string)[]
    hosts?: (string)[]
    custom_scheme_count?: number
    app_link_count?: number
    hijackable_count?: number
    entries?: ({
      activity?: string
      schemes?: (string)[]
      hosts?: (string)[]
      deeplinks?: (string)[]
      browsable?: boolean
      type?: string
      verified?: boolean
      hijackable?: boolean
    })[]
  }
  "deep_link_map"?: ({
    activity?: string
    short_name?: string
    exported?: boolean
    entries?: ({
      scheme?: string
      host?: string
      port?: string
      path?: string
      path_kind?: string
      browsable?: boolean
      auto_verify?: boolean
      app_link?: boolean
      verified?: boolean
      custom_scheme?: boolean
    })[]
    has_custom_scheme?: boolean
    verified_app_link?: boolean
    consumer?: null
  })[]
  "attack_surface_score"?: {
    score?: number
    rating?: string
    factors?: (string)[]
    exported_components?: number
    high_risk_components?: number
    deep_links?: number
  }
  "exploitability_score"?: {
    score?: number
    rating?: string
    reason?: string
  }
  "attack_graph"?: {
    nodes?: ({
      id?: string
      label?: string
      type?: string
      severity?: string
    })[]
    edges?: ({
      from?: string
      to?: string
      chain_id?: string
    })[]
    paths?: ({
      chain_id?: string
      title?: string
      severity?: string
      exploitability?: number
      sequence?: (string)[]
    })[]
    node_count?: number
    path_count?: number
  }
  "reachability_summary"?: {
    reachable?: number
    maybe?: number
    not_reachable?: number
    entry_points?: {
      has_browsable?: boolean
      has_custom_scheme?: boolean
      has_exported_activity?: boolean
      has_exported_provider?: boolean
      has_exported_service_or_receiver?: boolean
      network_reachable?: boolean
      apk_distributable?: boolean
      any_external_component?: boolean
    }
    primary_entry_point?: string
  }
  "attack_paths"?: ({
    title?: string
    chain_id?: null | string
    steps?: (string)[]
    impact?: string
    likelihood?: string
    exploitability?: number
    severity?: string
    chain_confidence?: string
  })[]
  "resolution_scores"?: {
    total_findings?: number
    source_applicable?: number
    source_not_applicable?: number
    source_resolved?: number
    view_code_enabled?: number
    evidence_backed?: number
    source_resolution_pct?: number
    evidence_coverage_pct?: number
    view_code_coverage_pct?: number
  }
  "trust_score"?: {
    applicable?: boolean
    partial?: boolean
    score?: number
    rating?: string
    factors?: {
      evidence_quality?: number
      source_resolution?: number
      ownership_certainty?: number
      chain_confidence?: number
    }
    meaning?: string
  }
  "apkleaks_integration"?: {
    bridge?: {
      candidates?: number
      bridged?: number
      skipped_unmasked?: number
      skipped_existing?: number
    }
    reconcile?: {
      reconciled?: number
      removed?: number
      unmatched?: number
    }
  }
  "ownership_summary"?: {
    by_owner_type?: {
      Application?: number
      ThirdPartySDK?: number
      AndroidFramework?: number
      GoogleSDK?: number
      VendorSDK?: number
      OpenSourceLibrary?: number
      GeneratedCode?: number
      Unknown?: number
    }
    third_party_components?: ((number | string)[])[]
    total?: number
  }
  "library_noise_stats"?: {
    demoted?: number
  }
  "confidence_summary"?: {
    by_band?: {
      High?: number
      Medium?: number
      Low?: number
    }
    version?: string
    weights?: {
      detection?: number
      ownership?: number
      evidence?: number
      context?: number
      exploitability?: number
    }
  }
  "evidence_summary"?: {
    by_quality?: {
      Excellent?: number
      Weak?: number
      Good?: number
      Moderate?: number
    }
    version?: string
  }
  "triage_summary"?: {
    by_decision?: {
      Review?: number
      Show?: number
      FalsePositive?: number
      GeneratedCode?: number
    }
    by_visibility?: {
      Review?: number
      Show?: number
      HiddenByDefault?: number
    }
    total?: number
    hidden_by_default?: number
    visible?: number
    noise_reduction_pct?: number
    version?: string
  }
  "evidence_selection_summary"?: {
    version?: string
    bug_bounty_mode?: boolean
    findings_annotated?: number
    multi_candidate_findings?: number
    primary_location_corrected?: number
  }
  "hardening_assessment"?: {
    version?: number
    status?: string
    reason?: string
    observations?: ({
      technique?: string
      state?: string
      file?: string
      method?: string
      line?: number
      call?: string
      arguments?: (null | number)[]
      snippet?: string
      reason?: string
      ownership?: string
      reachability?: string
      owner_type?: string
      owner_name?: string
      owner_confidence?: number
      owner_reason?: string
      matched_package_prefix?: null | string
      matched_rule?: string
      matched_signature?: string
      classification_stage?: string
      package_prefix?: string
      sdk_name?: string
    })[]
    files_checked?: number
    files_read?: number
    skipped_counts?: {
      over_size_limit?: number
      unreadable?: number
    }
    skipped_files?: { file: string; reason: string }[]
    skipped_files_limit?: number
    limitations?: string
  }
  "security_controls"?: {
    cert_pinning?: {
      state?: string
      evidence?: ({
        source?: string
        polarity?: string
        signal?: string
        detail?: string
      })[]
    }
    cleartext?: {
      state?: string
      evidence?: ({
        source?: string
        polarity?: string
        signal?: string
        detail?: string
      })[]
    }
    root_detection?: {
      state?: string
      evidence?: ({
        source?: string
        polarity?: string
        signal?: string
        detail?: string
      })[]
    }
    obfuscation?: {
      state?: string
      evidence?: ({
        source?: string
        polarity?: string
        signal?: string
        detail?: string
      })[]
    }
    frida_detection?: {
      state?: string
      evidence?: ({
        source?: string
        polarity?: string
        signal?: string
        detail?: string
      })[]
    }
    safetynet_play_integrity?: {
      state?: string
      evidence?: (unknown)[]
    }
    flag_secure?: {
      state?: string
      evidence?: ({
        source?: string
        polarity?: string
        signal?: string
        detail?: string
      })[]
    }
    sqlcipher?: {
      state?: string
      evidence?: (unknown)[]
    }
  }
  "attack_chains_v2_summary"?: {
    count?: number
    by_type?: Record<string, number>
    by_severity?: {
      high?: number
      medium?: number
    }
    blocked?: number
    version?: string
  }
  "bug_bounty_summary"?: {
    by_state?: Record<string, number>
    likely_reportable?: number
    reportable_candidates?: number
    chains_assessed?: number
    version?: string
  }
  "analyst_summary"?: {
    top_risks?: ({
      finding_key?: string
      canonical_id?: string
      id?: string
      title?: string
      severity?: string
      why?: string
    })[]
    most_exploitable_chains?: ({
      title?: string
      summary?: string
      severity?: string
      exploitability?: number
      confidence?: number
      risk_score?: null
    })[]
    high_confidence_findings?: {
      count?: number
      items?: ({
        title?: string
        severity?: string
      })[]
    }
  }
  "masvs_coverage"?: ({
    category?: string
    controls_present?: (string)[]
    controls_missing?: (string)[]
    score?: number
    maturity?: string
    assessment_status?: string
    score_kind?: string
    controls_verified?: (unknown)[]
    controls_unobserved?: (string)[]
    unimplemented_indicators?: (string)[]
    confidence?: string
    evidence?: {
      controls?: (string)[]
      finding_count?: number
      weaknesses?: ({
        title?: string
        severity?: string
      })[]
    }
  })[]
  "masvs_summary"?: {
    overall_score?: number
    overall_maturity?: string
    score_kind?: string
    assessment_status?: string
    framework_versions?: {
      masvs?: string
      mobile_top10?: string
    }
    unmapped_finding_count?: number
    weakest_category?: string
    weakest_maturity?: string
    highest_risk_category?: string
    most_findings_category?: string
    top_weaknesses?: ({
      category?: string
      score?: number
      maturity?: string
    })[]
    strong_controls?: (string)[]
    coverage_radar?: ({
      category?: string
      score?: number
    })[]
  }
  "standards_assessment"?: {
    framework_versions?: {
      masvs?: string
      mastg_release?: string
      mobile_top10?: string
    }
    reference_date?: string
    reference_commit?: string
    scope?: string
    tests?: ({
      test_id?: string
      title?: string
      platform?: string
      maswe?: (string)[]
      masvs?: (string)[]
      profiles?: (string)[]
      techniques?: (string)[]
      reference_url?: string
      execution_status?: string
      assessment_outcome?: string
      observations?: ({
        rule_id?: string
        file_path?: string
        line?: number
        evidence_type?: string
      })[]
      evaluation_reason?: string
      remaining_work?: (string)[]
    })[]
    test_count?: number
    passed?: number
    needs_review?: number
    not_assessed?: number
  }
  "permissions_workspace"?: ({
    permission?: string
    short_name?: string
    type?: string
    severity?: string
    reason?: string
    description?: string
    where_used?: (string)[]
    used_in_files?: (string)[]
    reference_count?: number
    evidence?: ({
      path?: string
      line?: number
      snippet?: string
    })[]
    findings?: string[]
  })[]
  "certificate_workspace"?: {
    md5?: string;
    subject?: string
    issuer?: string
    serial?: string
    sha1?: string
    sha256?: string
    sha512?: string | null
    algorithm?: string
    origin?: string
    key_size?: number
    key_type?: string
    signature_schemes?: (string)[]
    debug_cert?: boolean
    self_signed?: boolean
    janus_possible?: boolean
    valid_from?: string
    valid_to?: string
    expired?: boolean
    findings?: (string)[]
    issues?: ({
      id?: string
      title?: string
      severity?: string
      affected_versions?: string
      attack_scenario?: string
      prerequisites?: (string)[]
      business_impact?: string
      technical_impact?: string
      masvs?: string
      owasp?: string
      remediation?: string
      developer_fix?: string
    })[]
    issue_count?: number
  }
  "android_posture"?: {
    debuggable?: {
      value?: boolean
      risk?: string
      reason?: string
    }
    allowBackup?: {
      value?: boolean
      risk?: string
      reason?: string
    }
    minSdk?: {
      value?: number
      risk?: string
    }
    targetSdk?: {
      value?: number
      risk?: string
    }
    cleartextTraffic?: {
      value?: boolean
      risk?: string
      reason?: string
    }
    networkSecurityConfig?: {
      value?: boolean
      risk?: string
      reason?: string
    }
    signatureScheme?: {
      value?: (string)[]
      risk?: string
    }
    janusRisk?: {
      value?: boolean
      risk?: string
    }
    backupRisk?: {
      value?: boolean
      risk?: string
    }
    legacyAndroidSupport?: {
      value?: boolean
      risk?: string
    }
    installationOnOldVersions?: {
      value?: boolean
      risk?: string
    }
    rootDetection?: {
      value?: boolean | null
      risk?: string
      reason?: string
    }
    fridaDetection?: {
      value?: boolean
      risk?: string
      reason?: string
    }
    screenshotProtection?: {
      value?: null
      risk?: string
      reason?: string
    }
    certificatePinning?: {
      value?: boolean | null
      risk?: string
      reason?: string
    }
  }
  "network_workspace"?: {
    pinned_domains?: string[];
    domains?: (string)[]
    urls?: (string)[]
    websockets?: string[]
    endpoints?: (string)[]
    ips?: ({
      ip?: string
      type?: string
      priority?: string
      severity?: string
      confidence?: number
      confidence_label?: string
      validation_status?: string
      file_path?: string
      line?: number
      snippet?: string
      file_evidence?: ({
        path?: string
        lines?: (number)[]
        snippet?: string
      })[]
      version?: number
      classification?: string
      classification_label?: string
      owner_type?: string
      owner?: string
      owner_name?: string
      occurrences?: number
      merged_files?: (string)[]
      geo?: string; country?: string;
    intelligence?: (string)[]
      reason?: string
      confidence_reason?: string
      suppressed?: boolean
    })[]
    trust_anchors?: {
      system?: boolean | null
      user?: boolean | null
      custom?: string[]
    }
    cleartext_enabled?: boolean
    pinning_detected?: boolean
    network_security_config?: boolean
  }
  "taint_flows_reconciled"?: ({
    source?: string
    source_cat?: string
    sink?: string
    sink_cat?: string
    risk?: string
    call_sites?: ({
      file?: string
      line?: number
      call_chain?: (string)[]
      method_name?: string
      owner_type?: string
    })[]
    call_site_count?: number
    call_chain?: (string)[]
    file?: string
    line?: number
    method_name?: string
    owner_type?: string
  })[]
  "taint_graph"?: ({
    confidence?: string; class_name?: string;
    id?: string
    source?: string
    source_cat?: string
    sink?: string
    sink_cat?: string
    call_chain?: (string)[]
    file?: string
    line?: number
    method_name?: string
    risk?: string
    call_site_count?: number
    call_sites?: ({
      file?: string
      line?: number
      call_chain?: (string)[]
      method_name?: string
      owner_type?: string
    })[]
    snippet?: string
    evidence_view?: null | {
      primary?: {
        file?: string
        line?: number
        snippet?: string
        owner_type?: string
        owner_name?: string
        source?: string
        score?: number
        reasons?: (string)[]
      }
      supporting?: ({
        file?: string
        line?: number
        snippet?: string
        owner_type?: string
        owner_name?: string
        source?: string
        score?: number
        reasons?: (string)[]
      })[]
      additional_references?: ({
        file?: string
        line?: number
        snippet?: string
        owner_type?: string
        owner_name?: string
        source?: string
        score?: number
        reasons?: (string)[]
      })[]
      hidden_library_evidence?: {
        count?: number
        owners?: (unknown)[]
        items?: (unknown)[]
      }
      evidence_score?: number
      selection_reason?: string
      evidence_confidence?: number
      evidence_ownership?: string
      evidence_source?: string
      provenance?: {
        version?: string
        detection_count?: number
        engines?: (string)[]
        sources?: ({
          engine?: string
          rule_id?: string
          confidence?: number
        })[]
        evidence_count?: number
        merged_files?: (string)[]
        merged_locations?: ({
          file_path?: string
          line?: number
        })[]
        conflicts?: (unknown)[]
        resolutions?: Record<string, unknown>
        score?: number
        reason?: string
      }
      detection_sources?: (string)[]
      reachability?: string
      in_attack_chain?: boolean
      bug_bounty_mode?: boolean
      framework_only?: boolean
      fallback?: boolean
    }
    obfuscation_note?: string
    verifiable?: boolean
    plain_summary?: string
    why_it_matters?: string
    source_explainer?: string
    sink_explainer?: string
  })[]
  "finding_accounting"?: {
    fp_removed_pre_triage?: number
    findings_suppressed_display?: number
    labels?: {
      fp_removed_pre_triage?: string
      findings_suppressed_display?: string
    }
    help?: {
      fp_removed_pre_triage?: string
      findings_suppressed_display?: string
    }
  }
  "ciso_summary"?: {
    overall_posture?: string
    risk_rating?: string
    security_grade?: string
    security_score?: number
    trust_score?: number
    security_maturity?: {
      label?: string
      score?: number
      weakest_area?: string
      strongest_controls?: (string)[]
    }
    most_critical_issue?: string
    business_risks?: ({
      risk?: string
      detail?: string
    })[]
    attack_surface_concerns?: (string)[]
    exploitability?: {
      score?: number
      rating?: string
      reachable_findings?: number
    }
    prioritized_remediation?: ({
      priority?: string
      item?: string
      action?: string
    })[]
  }
  "developer_summary"?: {
    groups?: ({
      area?: string
      blurb?: string
      count?: number
      max_severity?: string
      priority?: string
      what_found?: ({
        title?: string
        severity?: string
        file?: string
        line?: number
      })[]
      why_dangerous?: string
      fix?: string
      code_example?: string
      masvs?: string
    })[]
    group_count?: number
    covered_findings?: number
    areas_with_issues?: (string)[]
  }
}
