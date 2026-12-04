// Locate a snippet within fetched file content. Returns { lines:[...], focus }
// covering every consecutive snippet line that matches, or null. Matching the
// whole snippet block (not just one line) gives a real multi-line range.
import type { SourceEvidence } from '../../api/source'
export function locateSnippet(content: string, snippet?: string) {
  if (!content || !snippet) return null
  const fileLines = content.split('\n')
  const snipLines = String(snippet).split('\n').map(s => s.trim()).filter(s => s.length > 4)
  if (!snipLines.length) return null
  // Anchor on the most distinctive snippet line, then extend to neighbours.
  const anchor = [...snipLines].sort((a, b) => b.length - a.length)[0]
  const idx = fileLines.findIndex(l => l.includes(anchor))
  if (idx < 0) return null
  const matched = new Set([idx + 1])
  for (const sl of snipLines) {
    const j = fileLines.findIndex(l => l.includes(sl))
    if (j >= 0 && Math.abs(j - idx) <= snipLines.length + 2) matched.add(j + 1)
  }
  const lines = [...matched].sort((a, b) => a - b)
  return { lines, focus: idx + 1 }
}

// Find the 1-based line of the first occurrence of any needle (case-sensitive).
function locateToken(content: string, needles: string | string[]) {
  if (!content) return null
  const fileLines = content.split('\n')
  for (const n of (Array.isArray(needles) ? needles : [needles])) {
    if (!n || String(n).length < 3) continue
    const idx = fileLines.findIndex(l => l.includes(n))
    if (idx >= 0) return idx + 1
  }
  return null
}

// Deterministic line-resolution chain (Phase 11.86 Task 2). Given fetched file
// content and an evidence entry, return { lines, focus, approximate, strategy }.
// Never fabricates an exact line: anything past declared lines is flagged
// approximate. Missing anchors open the file without highlighting a made-up line.
export function resolveEvidenceLines(content: string, ev: SourceEvidence = {}) {
  // Guard against a declared line that does not exist in the rendered content (e.g. a raw
  // binary artifact index, or a decoded XML shorter than the claimed line). Trusting it
  // would scroll to a nonexistent row (silent no-scroll) or the wrong line. Keep only in-range
  // declared lines; if none survive, fall through to snippet/token resolution below.
  const totalLines = content ? content.split('\n').length : 0
  const inRange = (n?: number | null): n is number => Number.isInteger(n) && n! >= 1 && n! <= totalLines
  const declared = (ev.lines || []).filter(inRange)
  if (declared.length) return { lines: declared, focus: inRange(ev.highlightLine) ? ev.highlightLine : declared[0], approximate: !!ev.approximate, strategy: ev.source || 'saved location' }

  if (ev.snippet) {
    const hit = locateSnippet(content, ev.snippet)
    if (hit) return { ...hit, approximate: true, strategy: 'snippet match' }
  }
  if (ev.className) {
    const ln = locateToken(content, [`class ${ev.className}`, `interface ${ev.className}`, `object ${ev.className}`, ev.className])
    if (ln) return { lines: [ln], focus: ln, approximate: true, strategy: 'class-name match' }
  }
  if (ev.methodName) {
    const ln = locateToken(content, [`${ev.methodName}(`, ev.methodName])
    if (ln) return { lines: [ln], focus: ln, approximate: true, strategy: 'method-name match' }
  }
  if ((ev.titleKeywords || []).length) {
    const ln = locateToken(content, ev.titleKeywords!)
    if (ln) return { lines: [ln], focus: ln, approximate: true, strategy: 'title-keyword match' }
  }
  return { lines: [], focus: null, approximate: false, strategy: 'No source line recorded or resolved' }
}

export function sourceDisplayContent(rawContent: string, language: string, evidence: SourceEvidence = {}) {
  // Saved source coordinates refer to original rows, not prettified JSON rows.
  if (language !== 'json' || (evidence.lines || []).length || evidence.snippet || evidence.className || evidence.methodName || evidence.titleKeywords?.length) return rawContent
  try { return JSON.stringify(JSON.parse(rawContent), null, 2) } catch { return rawContent }
}

