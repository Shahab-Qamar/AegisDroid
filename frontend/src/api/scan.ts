import type { ScanResults } from './results'
export interface ScanTask {
  id: string
  label: string
  state: string
  started_at?: string | null
  duration_ms?: number | null
}
export interface ScanFrame {
  scan_id?: string
  created_at?: string | null
  message?: string
  status?: string
  stage?: string
  progress?: number
  error?: string
  detail?: string
  queue_position?: number
  result?: ScanResults
  activity?: {
    tasks?: ScanTask[]
    events?: { at: string; label: string; state: string }[]
    updated_at?: string | null
  }
}
