export interface AiProvider { id: string; name?: string; available?: boolean; reason?: string; models?: string[]; default_model?: string }
export interface AiActionResult {
  action?: string; provider?: string; model?: string; mode?: string; error?: string; cached?: boolean;
  confidence?: string; summary?: string; reasoning?: string; answer?: string; limitations?: string; note?: string;
  result?: {
    [key: string]: unknown;
    answer?: string; limitations?: string; likelihood?: string; false_positive?: boolean; reasoning?: string; manual_steps?: string[];
    priority?: string; expected_impact?: string; manual_validation_steps?: string[]; required_prerequisites?: string[];
    summary?: string; steps?: string[]; commands?: string[]; assumptions?: string[];
    why_vulnerable?: string; current_code?: string; patched_code?: string; best_practice?: string; masvs?: string; owasp?: string;
  }
}
