import type { ReactNode } from 'react'
import type { Finding } from '../../api/findings'
import type { SourceEvidence } from '../../api/source'
// Shared atoms + data helpers for the Phase 13 workspace. Presentation only.
import { useEffect } from 'react'
import { chainEvidenceTargets, getEvidenceView, humanizeOwnership } from './evidence-model.ts'

export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']
export const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
export const SEV_COLOR: Record<string, string> = {
  critical: '#7f1d1d', high: '#dc2626', medium: '#ea8600', low: '#3b82f6', info: '#6b7280',
}

export function normSev(s: unknown) {
  const v = String(s || 'info').toLowerCase()
  return SEV_ORDER.includes(v) ? v : 'info'
}

export function SeverityTag({ severity, compact }: { severity?: string; compact?: boolean }) {
  const s = normSev(severity)
  return <span className={`ws-tag ws-sev ws-sev--${s}${compact ? ' ws-sev--compact' : ''}`}>{s.toUpperCase()}</span>
}

export function SoftTag({ children, title }: { children?: ReactNode; title?: string }) {
  if (!children) return null
  return <span className="ws-tag ws-tag--soft" title={title}>{children}</span>
}

export function Dot({ color }: { color?: string }) {
  return <span className="ws-dot" style={{ background: color }} />
}

export function EmptyState({ title, body }: { title: ReactNode; body?: ReactNode }) {
  return (
    <div className="ws-empty">
      <h3>{title}</h3>
      {body ? <p style={{ textAlign: 'center' }}>{body}</p> : null}
    </div>
  )
}

export function Metric({ label, value, sub, rating }: { label: ReactNode; value?: ReactNode; sub?: ReactNode; rating?: string }) {
  return (
    <div className="ws-metric">
      <div className="ws-metric__label">{label}</div>
      <div className="ws-metric__value">{value}</div>
      {rating ? <span className={`ws-rating ws-rating--${rating}`} style={{ marginTop: 6 }}>{rating}</span> : null}
      {sub ? <div className="ws-metric__sub">{sub}</div> : null}
    </div>
  )
}

// Derive severity counts from findings (never trust a possibly-stale blob count).
export function severityCounts(findings: Finding[] = []) {
  const c: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const f of findings) c[normSev(f.severity)] += 1
  return c
}

export function ownershipLabel(f?: Finding | null) {
  return humanizeOwnership((f && (f.ownership_label || f.ownership)) || '')
}

export function confidenceLabel(f: Finding) {
  if (f.confidence_breakdown?.band) return String(f.confidence_breakdown.band).toUpperCase()
  const value = f.overall_confidence ?? f.confidence_score ?? f.confidence
  if (value == null || value === '') return ''
  const n = Number(value)
  if (Number.isFinite(n)) return n >= 75 ? 'HIGH' : n >= 50 ? 'MEDIUM' : n >= 25 ? 'LOW' : 'INFORMATIONAL'
  return ''
}

export function findingPath(f: Finding) {
  return f.file_path || f.full_path || (f.file_evidence?.[0]?.path) || ''
}

export function findingLines(f: Finding): number[] {
  if (f.line) return [f.line]
  if (f.line_number) return [f.line_number]
  const ex = f.analyst_explanation || {}
  const loc = (ex.evidence_locations || [])[0]
  if (loc && (loc.highlight_line || loc.line_start)) return [(loc.highlight_line || loc.line_start)!]
  const fe = f.file_evidence?.[0]
  if (fe?.lines?.length) return fe.lines
  if (fe?.line) return [fe.line]
  return []
}

// Expand an inclusive [start..end] line span into an array (capped so a bad
// range can't explode the highlight). Returns [] when no usable span.
function lineRange(start: unknown, end: unknown, cap = 60) {
  const s = Number(start), e = Number(end)
  if (!Number.isFinite(s)) return []
  if (!Number.isFinite(e) || e < s) return [s]
  return Array.from({ length: Math.min(e - s + 1, cap) }, (_, i) => s + i)
}

// Distinctive keyword tokens from a finding title, for last-resort file search.
export function titleKeywords(title?: string) {
  const STOP = new Set(['the', 'and', 'for', 'with', 'this', 'that', 'into', 'from', 'over',
    'chain', 'attack', 'finding', 'issue', 'risk', 'used', 'via', 'app', 'android', 'detected',
    'missing', 'insecure', 'exposed', 'enabled', 'disabled', 'usage', 'use', 'potential'])
  return String(title || '')
    .replace(/[^A-Za-z0-9_.\s-]/g, ' ')
    .split(/\s+/)
    .map(t => t.trim())
    .filter(t => t.length >= 4 && !STOP.has(t.toLowerCase()))
    .slice(0, 6)
}

// Class identifier implied by a source file path (e.g. .../PrivateActivity.java
// → "PrivateActivity"). Used for class-name search when no line is declared.
export function classFromPath(path?: string) {
  if (!path) return ''
  const base = String(path).split('/').pop()!.split('\\').pop()!
  const stem = base.replace(/\.(java|kt|kts|smali|js|ts)$/i, '')
  return /^[A-Za-z_]\w*$/.test(stem) ? stem : ''
}

// Normalize every evidence location for a finding into one ordered list so the
// code viewer can navigate prev/next. Each entry:
//   { path, line, lines, lineStart, lineEnd, highlightLine, snippet, source,
//     approximate, className, titleKeywords }
// `approximate` means the line was not declared and must be resolved/estimated.
export function buildEvidence(finding?: Finding | null) {
  const f = finding || {}
  const ex = f.analyst_explanation || {}
  const kws = titleKeywords(f.title || f.name)
  const out: (SourceEvidence & { path: string; lines: number[] })[] = []
  const seen = new Set()
  const push = ({ path, lineStart, lineEnd, highlightLine, snippet, source, approximate }: SourceEvidence) => {
    if (!path) return
    const declared = highlightLine || lineStart || null
    // Collapse the same physical location reported by multiple sources (analyst
    // evidence + code reference + finding location often all point at one line):
    // when the line is known, dedup by path#line so it is ONE navigable location,
    // not three identical ones. Approximate entries (no line) stay distinct by
    // source+snippet so genuinely different guesses are still shown.
    const key = declared ? `${path}#${declared}` : `${path}#${source}#${(snippet || '').slice(0, 40)}`
    if (seen.has(key)) return
    seen.add(key)
    const lines = highlightLine && lineStart
      ? lineRange(lineStart, lineEnd).concat(lineRange(highlightLine, highlightLine)).filter((v, i, a) => a.indexOf(v) === i).sort((a, b) => a - b)
      : (lineStart ? lineRange(lineStart, lineEnd) : (highlightLine ? [highlightLine] : []))
    out.push({
      path,
      line: declared,
      lines,
      lineStart: lineStart || null,
      lineEnd: lineEnd || null,
      highlightLine: highlightLine || null,
      snippet: snippet || '',
      source,
      approximate: !!approximate || !declared,
      className: classFromPath(path),
      titleKeywords: kws,
    })
  }
  // The drawer and navigation share the backend's selected primary proof.
  if (f.evidence_view || f.evidence_selection || f.is_attack_chain) {
    const p = getEvidenceView(f).primary
    if (p && (!p.artifact || p.binary)) {
      push({ path: p.file, lineStart: p.line, lineEnd: p.line, snippet: p.snippet, source: p.source || 'selected evidence', approximate: p.approximate })
    }
  }
  // 0. Chain findings aggregate evidence as evidence_references[] + steps[].evidence,
  // not the regular file_path/file_evidence shape. Normalize them so "View Code"
  // lands on the exact line like a regular finding (each step's own file:line).
  if (f.is_attack_chain || f.in_attack_chain) {
    for (const t of chainEvidenceTargets(f)) {
      push({ path: t.file, lineStart: t.line || null, lineEnd: t.line || null, snippet: t.snippet, source: 'chain evidence' })
    }
    if (f.is_attack_chain && out.length) return out   // members retain their own supporting proof
  }
  // 1. Analyst evidence_locations retain their supporting ranges.
  for (const l of (Array.isArray(ex.evidence_locations) ? ex.evidence_locations : [])) {
    if (l && l.file) push({ path: l.file, lineStart: l.line_start, lineEnd: l.line_end, highlightLine: l.highlight_line, snippet: l.snippet, source: 'analyst evidence' })
  }
  // 2. Structured code references.
  for (const e of (Array.isArray(f.file_evidence) ? f.file_evidence : [])) {
    if (e && e.path) {
      const ls = (e.lines && e.lines.length) ? e.lines[0] : e.line
      const le = (e.lines && e.lines.length) ? e.lines[e.lines.length - 1] : e.line
      push({ path: e.path, lineStart: ls, lineEnd: le, snippet: e.snippet, source: 'code reference', approximate: e.approximate })
    }
  }
  // 3. Top-level finding location.
  const p = f.file_path || f.full_path
  if (p) push({ path: p, lineStart: f.line || f.line_number, lineEnd: f.line || f.line_number, snippet: f.snippet || f.code_context, source: 'finding location' })

  // RUN 28 / BUG 1: mark a Android binary evidence entry with its symbol + strings index so "View Code"
  // shows the matched symbol and the surrounding strings at that index (a strings listing scrolled
  // to string #N) instead of a generic protections card. Data comes from the precomputed
  // evidence_view.primary (which the finding drawer already renders correctly).
  const bp = (f.evidence_view || {}).primary || {}
  if (bp.binary && out.length) {
    const target = out.find(e => e.path === bp.file) || out[0]
    target.binary = true
    target.symbol = bp.symbol || ''
    target.stringsIndex = bp.string_index || target.line || null
  }
  return out
}

// When a finding legitimately has no source mapping, surface the backend's real
// reason — never invent a code location. Returns a reason string, or '' when the
// finding does have evidence.
export function evidenceUnavailableReason(finding?: Finding | null) {
  const f = finding || {}
  if (buildEvidence(f).length) return ''
  if (f.source_unavailable_reason) return f.source_unavailable_reason
  if (f.source_applicable === false) return 'This issue originates from manifest metadata or higher-level analysis, not a single source line.'
  return 'No source mapping exists for this finding. This issue originates from manifest metadata or higher-level analysis.'
}

// Esc-to-close hook
export function useEscape(onClose: () => void) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [onClose])
}
