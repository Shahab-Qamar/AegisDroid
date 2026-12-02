export interface WorkspaceUser {
  username: string; role: string; email?: string; active?: number | boolean;
  created_at?: string | null; last_login?: string | null;
}
export interface RuleInput {
  rule_id: string; title: string; pattern: string; severity: string; platform: string;
  category: string; cwe: string; masvs: string; owasp: string; description: string; recommendation: string;
}
export interface CustomRule extends RuleInput { enabled: boolean; created_by?: string }
export interface Webhook {
  id: number; label?: string; type: string; url: string; active: boolean | number;
  events: string[]; last_status?: string | null; last_fired?: string | null;
}
export interface AuditEntry {
  id: number; created_at?: string; event: string; actor?: string; scan_id?: string;
  detail?: Record<string, unknown>;
}
