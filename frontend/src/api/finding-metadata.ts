// Retained finding metadata; optional fields preserve older scan compatibility.
export interface SavedFindingMetadata {
  "rule_id"?: string
  "attack_chain_id"?: string
  "attack_chain_members"?: ({
    id?: string
    title?: string
    severity?: string
    file_path?: string
  })[]
  "chain_confidence"?: string
  "reachability_proof"?: string
  "severity_reason"?: string
  "description"?: string
  "impact"?: string
  "recommendation"?: string
  "prerequisites"?: (string)[]
  "blocked"?: boolean
  "blocked_by"?: (unknown)[]
  "mitigations"?: (string)[]
  "confidence_explanation"?: {
    why_exists?: string
    why_members?: ({
      finding?: string
      title?: string
      owner?: string
      evidence?: string
      triage?: string
    })[]
    why_supporting?: (string)[]
    why_confidence?: {
      mean_member_confidence?: number
      mean_member_evidence?: number
      entry_reach_multiplier?: number
      formula?: string
      reachability_cap?: number
      reachability_proof?: string
    }
    why_exploitability?: {
      entry_base?: number
      avg_member_exploitability?: number
      app_control_bonus?: number
      blocked_penalty?: number
    }
    why_blocked?: string
    confidence?: string
    checks?: ({
      label?: string
      met?: boolean
    })[]
    summary?: string
  }
  "evidence_count"?: number
  "entry_point"?: {
    label?: string
    kind?: string
    component?: string
    reachable?: boolean
  }
  "graph"?: {
    nodes?: ({
      id?: string
      type?: string
      label?: string
      ref?: string
      metadata?: {
        kind?: string
        owner?: string
        confidence?: number
        evidence?: string
        role?: string
      }
    })[]
    edges?: ({
      source?: string
      target?: string
      relation?: string
      label?: string
    })[]
  }
  "version"?: string
  "cluster_id"?: string
  "bucket"?: string
  "fixability"?: string
  "evidence_type"?: string
  "owner_package"?: string
  "suppressed_reason"?: string
  "finding_key"?: string
  "bug_bounty"?: {
    reportability_score?: number
    reportability_state?: string
    research_value?: string
    verification_effort?: string
    business_impact?: string
    review_priority?: string
    recommended_next_step?: string
    positive_signals?: (string | {
      id?: string
      name?: string
      weight?: number
      reason?: string
    })[]
    negative_signals?: (string | {
      id?: string
      name?: string
      weight?: number
      reason?: string
    })[]
    reasoning?: (string)[]
    score_breakdown?: {
      base?: number
      positive?: number
      negative?: number
      category_boost?: number
    }
    version?: string
    policy?: string
    remediation_priority?: string
  }
  "analyst_explanation"?: {
    title?: string
    category_template?: string
    why_it_matters?: string
    attack_scenario?: string
    prerequisites?: (string)[]
    impact?: string
    remediation?: {
      summary?: string
      masvs?: (string)[] | string
      owasp?: (string)[] | string
      developer_fix?: string
    }
    references?: (string)[]
    false_positive_notes?: string
    confidence_reason?: string
    what_found?: string
    why_dangerous?: string
    developer_fix?: string
    code_example?: string
    evidence_locations?: ({
      file?: string
      line_start?: null | number
      line_end?: null | number
      highlight_line?: null | number
      snippet?: string
    })[]
  }
  "chain_evidence"?: ({
    snippet?: string
    finding_id?: string
    title?: string
    file?: string
    line?: number
    confidence?: string
    why_it_contributes?: string
    ownership?: string
    detection_sources?: (string)[]
    evidence_reason?: string
  })[]
  "poc"?: string
  "component"?: string
  "app_owned_exposure"?: boolean
  "sources"?: ({
    engine?: string
    rule_id?: string
    confidence?: null | number
  })[]
  "cwe"?: string
  "confidence_label"?: string
  "explanation"?: string
  "remediation"?: string
  "evidence"?: string | {
    file_path?: string
    line?: number
    snippet?: string
  }
  "merged_files"?: (string)[]
  "merged_locations"?: ({
    file_path?: string
    line?: number
  })[]
  "fusion"?: {
    version?: string
    detection_count?: number
    engines?: (string)[]
    sources?: ({
      engine?: string
      rule_id?: string
      confidence?: null | number
    })[]
    evidence_count?: number
    merged_files?: (string)[]
    merged_locations?: ({
      file_path?: string
      line?: number
    })[]
    conflicts?: ({
      field?: string
      values?: (string)[]
      chosen?: string
      rule?: string
    })[]
    resolutions?: {
      severity?: string
      category?: string
      primary_location?: {
        file_path?: string
        line?: number
      }
    }
    score?: number
    reason?: string
  }
  "view_code"?: boolean
  "ownership_badge"?: string
  "is_app_code"?: boolean
  "confidence_band"?: string
  "signal_quality"?: string
  "suppressed"?: boolean
  "exploitability_factors"?: (string)[]
  "reachability_path"?: (string)[]
  "likelihood"?: string
  "evidence_quality"?: string
  "reachability_confidence"?: string
  "detection_confidence"?: number
  "ownership_confidence"?: number
  "evidence_confidence"?: number
  "context_confidence"?: number
  "exploitability_confidence"?: number
  "confidence_stage"?: string
  "confidence_version"?: string
  "evidence_bundle"?: {
    evidence_id?: string
    version?: string
    items?: ({
      id?: string
      type?: string
      source?: string
      confidence?: number
      file_path?: string
      relative_path?: string
      line?: null | number
      column?: null
      end_line?: null | number
      end_column?: null
      snippet?: string
      decompiler_status?: string
      source_availability?: string
      generated_code?: boolean
      locator?: {
        class?: string
        package?: string
        component?: string
        source?: string
        sink?: string
        source_cat?: string
        sink_cat?: string
        caller?: string
        callee?: string
      }
      metadata?: Record<string, unknown>
    })[]
    primary?: {
      id?: string
      type?: string
      source?: string
      confidence?: number
      file_path?: string
      relative_path?: string
      line?: null | number
      column?: null
      end_line?: null | number
      end_column?: null
      snippet?: string
      decompiler_status?: string
      source_availability?: string
      generated_code?: boolean
      locator?: {
        class?: string
        package?: string
        component?: string
      }
      metadata?: Record<string, unknown>
    }
    evidence_types?: (string)[]
    sources?: (string)[]
    quality?: string
    quality_reason?: string
    verification_status?: string
    verification_reason?: string
    source_availability?: string
    generated_code?: boolean
    reproducible?: boolean
    reproduction?: {
      file?: string
      line?: number
      class?: string
      manifest_entry?: string
      snippet?: string
      steps?: (string)[]
      call_path?: (string)[]
    }
    correlation?: ({
      from?: string
      to?: string
      relation?: string
    })[]
    data_flow?: {
      source?: string
      sink?: string
      source_category?: string
      sink_category?: string
      entry_point?: string
      exit_point?: string
      path?: (string)[]
    }
    cross_references?: ({
      id?: string
      file?: string
      line?: null | number
      type?: string
    })[]
    ownership?: {
      owner_type?: string
      owner_name?: string
    }
    confidence?: {
      overall?: number
      band?: string
    }
    secret?: Record<string, unknown>
    content_hash?: string
    timestamp?: string
    item_count?: number
    location_count?: number
  }
  "triage"?: {
    decision?: string
    visibility?: string
    reason?: string
    rule_id?: string
    rule_name?: string
    rule_priority?: number
    confidence?: number
    documentation?: string
    matched_rules?: (string)[]
    safe_override?: boolean
    inputs?: {
      owner_type?: string
      owner_name?: string
      owner_confidence?: number
      overall_confidence?: number
      evidence_quality?: string
      verification?: string
      secret_status?: string
      reachability?: string
      is_app_code?: boolean
    }
    version?: string
  }
  "primary_evidence"?: {
    file_path?: string
    line?: number
    snippet?: string
    score?: number
    file_score?: number
    finding_score?: number
    owner_type?: string
    owner_name?: string
    source?: string
    selected_because?: (string)[]
    rejected_because?: (string)[]
  }
  "detected_location"?: {
    file_path?: string
    line?: number
    snippet?: string
    code_context?: string
  }
  "legacy_file_path"?: string
  "detected_ownership"?: {
    matched_package_prefix?: null | string
    matched_signature?: string
    owner_type?: string
    owner_confidence?: number
    owner_reason?: string
    matched_rule?: string
    classification_stage?: string
    owner_name?: string
    ownership_label?: string
    package_prefix?: string
    sdk_name?: string
  }
  "owner_reason"?: string
  "matched_package_prefix"?: null | string
  "matched_rule"?: string
  "matched_signature"?: string
  "classification_stage"?: string
  "taint_flow"?: {
    source?: string
    source_cat?: string
    sink?: string
    sink_cat?: string
    chain?: (string)[]
    risk?: string
  }
  "grouped"?: boolean
  "grouped_evidence"?: (string)[]
  "group_member_count"?: number
  "file_count"?: number
  "reachability_basis"?: string
  "package_prefix"?: string
  "validation_status"?: string
  "severity_original"?: string
  "library_noise"?: boolean
  "library_noise_reason"?: string
  "related_rule_ids"?: (string)[]
  "cloud_provider"?: string
  "cloud_type"?: string
  "security_control"?: boolean
  "reclassified_from"?: string
  "reachability_adjusted"?: boolean
  "prerequisite_met"?: boolean
  "framework_owned"?: boolean
  "owner_scope"?: string
  "app_owned_files"?: (string)[]
  "app_owned_file_count"?: number
  "platform"?: string
  "attack_chain_eligible"?: boolean
  "duplicates"?: number
  "posture"?: boolean
  "jni_static_methods"?: (string)[]
  "jni_uses_register_natives"?: boolean
  "verbose_only"?: boolean
  "is_pair"?: boolean
  "provider"?: string
  "type"?: string
  "relationship_type"?: string
  "relationship_confidence"?: string
  "masked_value"?: string
  "value"?: string
  "value_sha256"?: string
  "members"?: (string)[]
  "components"?: ({
    id?: string
    type?: string
    provider?: string
    masked_value?: string
    value_sha256?: string
    file_path?: string
    line?: number
  })[]
  "paired_with"?: (string)[]
  "exposure_score"?: number
  "exploitability_score"?: number
  "validation_result"?: string
  "validated"?: boolean
  "privileges"?: (unknown)[]
  "can_validate"?: boolean
  "risk_level"?: string
  "primary_category"?: string
  "secret_intelligence"?: {
    secret_type?: string
    provider?: string
    status?: string
    detection_confidence?: number
    ownership_confidence?: number
    evidence_confidence?: number
    validation_confidence?: number
    context_score?: number
    usage_referenced?: boolean | null
    overall_confidence?: number
    entropy?: number
    length?: number
    format_valid?: boolean
    recognized_format?: boolean
    structure_valid?: boolean | null
    checksum_valid?: null
    environment?: string
    context?: string
    owner_type?: string
    false_positive?: boolean
    validation_reason?: string
    reasons?: {
      detected?: string
      classified?: string
      provider?: string
      confidence?: string
      context?: string
      rejected?: string
    }
    version?: string
  }
  "secret_status"?: string
  "secret_overall_confidence"?: number
  "secret_context_score"?: number
  "secret_validation_reason"?: string
  "detector_confidence"?: number
  "display_severity"?: string
  "severity_computed"?: string
  "paired_into"?: string
  "provenance"?: string
  "kind"?: string
  "redact_context"?: boolean
  "intelligence"?: {
    finding_id?: string
    attack_chain_id?: string
    owner_type?: string
    owner_confidence?: number
    owner_reason?: string
    classification_stage?: string
    detection_confidence?: number
    ownership_confidence?: number
    evidence_confidence?: number
    context_confidence?: number
    exploitability_confidence?: number
    overall_confidence?: number
    confidence_reason?: string
    confidence_breakdown?: {
      dimensions?: {
        detection?: {
          score?: number
          weight?: number
          factors?: (string)[]
        }
        ownership?: {
          score?: number
          weight?: number
          factors?: (string)[]
        }
        evidence?: {
          score?: number
          weight?: number
          factors?: (string)[]
        }
        context?: {
          score?: number
          weight?: number
          factors?: (string)[]
        }
        exploitability?: {
          score?: number
          weight?: number
          factors?: (unknown)[]
        }
      }
      weighted_overall?: number
      overall?: number
      band?: string
      stage?: string
      version?: string
    }
    confidence_stage?: string
    evidence_bundle?: {
      evidence_id?: string
      version?: string
      items?: ({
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
      })[]
      primary?: {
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
      }
      evidence_types?: (string)[]
      sources?: (string)[]
      quality?: string
      quality_reason?: string
      verification_status?: string
      verification_reason?: string
      source_availability?: string
      generated_code?: boolean
      reproducible?: boolean
      reproduction?: {
        file?: string
        line?: number
        snippet?: string
        steps?: (string)[]
      }
      correlation?: ({
        from?: string
        to?: string
        relation?: string
      })[]
      data_flow?: Record<string, unknown>
      cross_references?: ({
        id?: string
        file?: string
        line?: number
        type?: string
      })[]
      ownership?: {
        owner_type?: string
        owner_name?: string
      }
      confidence?: {
        overall?: number
        band?: string
      }
      secret?: {
        status?: string
        type?: string
        provider?: string
      }
      content_hash?: string
      timestamp?: string
      item_count?: number
      location_count?: number
    }
    triage?: {
      decision?: string
      visibility?: string
      reason?: string
      rule_id?: string
      rule_name?: string
      rule_priority?: number
      confidence?: number
      documentation?: string
      matched_rules?: (string)[]
      safe_override?: boolean
      inputs?: {
        owner_type?: string
        owner_name?: string
        owner_confidence?: number
        overall_confidence?: number
        evidence_quality?: string
        verification?: string
        secret_status?: string
        reachability?: string
        is_app_code?: boolean
      }
      version?: string
    }
    in_attack_chain?: boolean
    bug_bounty?: {
      reportability_score?: number
      reportability_state?: string
      research_value?: string
      verification_effort?: string
      business_impact?: string
      review_priority?: string
      recommended_next_step?: string
      positive_signals?: ({
        id?: string
        name?: string
        weight?: number
        reason?: string
      })[]
      negative_signals?: ({
        id?: string
        name?: string
        weight?: number
        reason?: string
      })[]
      reasoning?: (string)[]
      score_breakdown?: {
        base?: number
        positive?: number
        negative?: number
        category_boost?: number
      }
      version?: string
      policy?: string
    }
    matched_signature?: string
    owner_name?: string
    matched_package_prefix?: string
    matched_rule?: string
    sdk_name?: string
  }
  "summary"?: string
  "goal"?: string
  "required_findings"?: (string)[]
  "supporting_findings"?: (string)[]
  "overall_evidence_quality"?: string
  "overall_impact"?: string
  "affected_components"?: (string)[]
  "affected_classes"?: (string)[]
  "affected_methods"?: (unknown)[]
  "triage_summary"?: {
    Show?: number
    Review?: number
  }
  "ownership_summary"?: {
    Application?: number
    Unknown?: number
  }
  "narrative"?: ({
    order?: number
    title?: string
    description?: string
    finding?: string
    evidence?: string
  })[]
  "sdk_name"?: string
  "sql_injection_evidence"?: string
  "unresolved_evidence"?: boolean
}
