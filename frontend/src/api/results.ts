import type { Finding, SecretFinding } from './findings'
import type { FileAnnotation } from '../features/workspace/source-explorer-model'
import type { ProtectionAssessment } from './source'
import type { SavedResultMetadata } from './result-metadata'

export interface GraphNode { id: string; type?: string; label?: string; ref?: string; metadata?: { role?: string } }
export interface GraphEdge { source: string; target: string; relation: string; label?: string }
export interface AttackGraph { nodes?: GraphNode[]; edges?: GraphEdge[] }
export interface AttackChain extends Finding {
  id: string
  graph?: AttackGraph
  reachability_proof?: string
  blocked?: boolean
  blocked_by?: string[]
  summary?: string
}
export interface ChainStep { label?: string; kind?: string; file?: string; file_path?: string; snippet?: string; line?: number; masked_value?: string; state?: string }
export interface ChainPath extends Finding { summary?: string; components?: ChainStep[]; call_chain?: string[] }
export interface CloudExposure {
  detail?: string; severity?: string; summary?: string; exposure_type?: string; provider?: string; confidence?: string;
  validation_result?: string; validation_reason?: string;
  evidence?: { detail?: string; target_masked?: string; file_path?: string; line?: number; snippet?: string };
}
export interface EngineStatus { execution_status?: string; error?: string; reason?: string; ran?: boolean; configs?: string[] }
type ComponentDeepLink = string | { scheme?: string; host?: string; port?: string; path?: string }

export interface AppComponent {
  name?: string; short_name?: string; exported?: boolean; permission?: string | null;
  read_permission?: string | null; write_permission?: string | null; permission_protection?: string;
  authorities?: string | string[]; actions?: string[]; intent_actions?: string[]; intent_filters?: string[];
  schemes?: string[]; hosts?: string[]; deeplinks?: ComponentDeepLink[]; deep_links?: ComponentDeepLink[];
  browsable?: boolean; is_launcher?: boolean;
}
export interface BundledComponent {
  product?: string; version?: string; ecosystem?: string; binary?: string; lookup_status?: string;
  lookup_error?: string; cve_count?: number;
}
export interface ScanResults extends Omit<SavedResultMetadata, 'suppressed_secrets' | 'cloud_exposures' | 'cloud_attack_paths' | 'android_posture' | 'attack_surface' | 'components'> {
  android_posture?: Record<string, { value?: string | number | boolean | string[] | null; risk?: string; reason?: string }>
  attack_surface?: Record<string, AppComponent[] | undefined>
  components?: BundledComponent[]
  native_libs?: unknown[]
  scan_id: string
  app_name?: string
  platform?: string
  filename?: string
  scan_time?: string
  vt_report?: unknown
  findings?: Finding[]
  secrets?: SecretFinding[]
  suppressed_secrets?: SecretFinding[]
  cloud_attack_paths?: ChainPath[]
  cloud_exposures?: CloudExposure[]
  attack_chains_v2?: AttackChain[]
  source_explorer?: { file_index?: Record<string, FileAnnotation>; security_index?: Record<string, string[]> }
  protection_assessment?: ProtectionAssessment
  framework?: { type?: string; details?: string[] }
  sast_engines?: Record<string, EngineStatus>
  scan_metrics?: {
    semgrep?: EngineStatus; taint?: EngineStatus; osv?: EngineStatus; virustotal?: EngineStatus
    modules?: Record<string, EngineStatus & { duration_ms?: number }>
  }
  decompile_info?: { tool_status?: Record<string, string>; errors?: string[]; tools_used?: string[] }
  react_native?: { bundles?: string[]; src_files?: number }
  flutter?: { bundles?: string[]; src_files?: number }
}
