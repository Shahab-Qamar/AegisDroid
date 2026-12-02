export interface FindingMeta { state?: string; assignee?: string; priority?: string }
export interface FindingComment { id: number; author?: string; created_at?: string; body: string }
export interface Suppression { id: number; rule_id?: string; file_pattern?: string; reason?: string }
export interface CollaborationData {
  meta: Record<string, FindingMeta>;
  comments: Record<string, FindingComment[]>;
  suppressions: Suppression[];
  share: { share_mode: string; owner?: string };
  legacy?: { meta: Record<string, FindingMeta>; comments: Record<string, FindingComment[]>; suppressions: Suppression[] };
}
