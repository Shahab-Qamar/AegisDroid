import type { ReactNode } from 'react'

export interface SourceEvidence {
  path?: string
  file?: string
  file_path?: string
  line?: number | null
  line_number?: number | null
  lines?: number[]
  lineStart?: number | null
  lineEnd?: number | null
  highlightLine?: number | null
  snippet?: string
  source?: string
  approximate?: boolean
  className?: string
  methodName?: string
  titleKeywords?: string[]
  binary?: boolean
  symbol?: string
  stringsIndex?: number | null
}
export interface SourceOptions extends SourceEvidence {
  binaryEvidence?: boolean
  evidence?: SourceEvidence[]
  evidenceIndex?: number
  index?: number
  view?: string
  forceLanguage?: string
  title?: string
}
export type OpenCode = (path: string | null | undefined, lines?: number[], options?: SourceOptions) => void
export interface BinaryInfo {
  label?: string
  name?: string
  note?: string
  size?: string
  details?: { label: string; value: ReactNode }[]
  protections?: { label: string; present: boolean }[]
  recoverable?: string[]
  linked_libraries?: string[]
}
export interface ProtectionObservation {
  call?: string
  owner_type?: string
  file?: string
  line?: number | null
  method?: string
  snippet?: string
  state?: string
  technique?: string
  arguments?: unknown[]
  reason?: string
}
export interface ProtectionAssessment {
  status?: string
  reason?: string
  observations?: ProtectionObservation[]
  files_read?: number | null
  files_checked?: number | null
  skipped_counts?: { over_size_limit?: number; unreadable?: number }
  skipped_files?: { file: string; reason: string }[]
}
