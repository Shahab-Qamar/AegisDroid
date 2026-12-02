import type { BundledComponent } from './results'
export interface FileEvidence {
  path?: string
  file?: string
  file_path?: string
  lines?: number[]
  line?: number | null
  line_number?: number | null
  line_start?: number | null
  line_end?: number | null
  highlight_line?: number | null
  snippet?: string
  owner_type?: string
  owner_name?: string
  source?: string
  score?: number
  reasons?: string[]
  binary?: boolean
  symbol?: string
  string_index?: number | null
  artifact?: boolean
  approximate?: boolean
  language?: string
  selected_because?: string[]
  rejected_because?: string[]
  evidence_id?: string
  finding?: string
}

export interface HiddenEvidence {
  count?: number
  owners?: string[]
  items?: FileEvidence[]
}

export interface EvidenceView {
  primary?: FileEvidence | null
  supporting?: FileEvidence[]
  additional_references?: FileEvidence[]
  hidden_library_evidence?: HiddenEvidence
  evidence_score?: number
  selection_reason?: string
  evidence_ownership?: string
  evidence_source?: string
  detection_sources?: string[]
  reachability?: string
  in_attack_chain?: boolean
  framework_only?: boolean
  artifact?: boolean
  binary?: boolean
  fallback?: boolean
}

import type { SavedFindingMetadata } from './finding-metadata'
export interface Finding extends Omit<SavedFindingMetadata, 'members' | 'component'> {
  call_chain?: string[]
  component?: string | BundledComponent
  kev?: boolean
  cve?: string
  cvss?: number
  fix_version?: string
  component_name?: string
  suppression_reason?: string
  entropy?: number
  members?: (Finding | string)[]
  finding_key_ambiguous?: boolean
  id?: string
  canonical_id?: string
  title?: string
  name?: string
  severity?: string
  category?: string
  source?: string
  source_module?: string
  discovery_method?: string
  detected_by?: string[]
  file_path?: string
  full_path?: string
  line?: number | null
  line_number?: number | null
  snippet?: string
  code_context?: string
  files?: string[]
  file_evidence?: FileEvidence[]
  owner_type?: string
  owner_name?: string
  ownership?: string
  ownership_label?: string
  source_resolved?: boolean
  source_applicable?: boolean
  source_unavailable_reason?: string
  evidence_view?: EvidenceView
  evidence_selection?: {
    primary?: FileEvidence
    supporting?: FileEvidence[]
    additional_references?: FileEvidence[]
    hidden?: HiddenEvidence
    rejected?: FileEvidence[]
    reason?: string
    framework_only?: boolean
  }
  evidence_references?: FileEvidence[]
  steps?: { finding?: string; evidence?: string; snippet?: string; title?: string; description?: string; type?: string }[]
  affected_files?: string[]
  reachability?: string
  in_attack_chain?: boolean
  is_attack_chain?: boolean
  exploitability?: number
  overall_exploitability?: number
  risk_score?: number | null
  overall_confidence?: number
  confidence_score?: number
  confidence?: number | string
  confidence_breakdown?: {
    band?: string
    dimensions?: Record<string, number | { score?: number; value?: number; reason?: string }>
    positive?: string[]
    negative?: string[]
  }
  fusion_score?: number
  owner_confidence?: number
  detection_count?: number
  confidence_reason?: string
  framework_name?: string
  framework?: string
  masvs?: string | string[]
  owasp?: string | string[]
}
export interface SecretFinding extends Finding {
  evidence?: { file_path?: string; line?: number; snippet?: string }
  members?: SecretFinding[]
}
