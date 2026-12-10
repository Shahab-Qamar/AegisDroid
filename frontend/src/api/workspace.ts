import type { AuthUser } from './auth'
import type { ScanResults } from './results'
import type { Finding } from './findings'
import type { OpenCode } from './source'
import type { CollabClient } from '../lib/collab'
export interface WorkspaceActions {
  onHome?: () => void; onExport?: () => void; onSignOut?: () => void; onCiGate?: () => void;
  onSbom: (results: ScanResults) => void; onSarif: (results: ScanResults) => void;
  user?: string | AuthUser;
}
export interface PanelProps {
  results: ScanResults; onOpenCode?: OpenCode | null; onOpenSection?: (id: string) => void;
  onOpenFinding?: (finding: Finding) => void; collab?: CollabClient; initialDetectionSource?: string;
}
