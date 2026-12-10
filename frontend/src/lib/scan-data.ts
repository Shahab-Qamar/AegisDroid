import type { Finding } from '../api/findings'
import type { ScanResults } from '../api/results'
import type { ScanFrame } from '../api/scan'
interface SectionItem { id: string; label: string; hint: string; platform?: string }
interface SectionGroup { title: string; items: SectionItem[]; platform?: string }
export interface Score { score?: number; grade?: string }
export interface LegacyHistoryEntry {
  scan_id?: string; app_name?: string; filename?: string; pkg?: string; package?: string; grade?: string;
  score?: number | Score; ss?: Record<string, number>; s_critical?: number; s_high?: number; s_medium?: number; s_low?: number; s_info?: number;
  icon_data?: string; app_info?: { icon_data?: string; package?: string }; platform?: string; scan_time?: string; created_at?: string; updated_at?: string;
}
export type LocalHistoryEntry = ReturnType<typeof normalizeHistoryEntry>
export type ScanPayload = Partial<ScanResults> & ScanFrame
export const SECTION_GROUPS: SectionGroup[] = [
  {
    title: 'Overview',
    items: [
      { id: 'dashboard', label: 'Overview', hint: 'Executive overview: scores, attack chains, and decision-driving context.' },
      { id: 'findings', label: 'Findings', hint: 'Reachability-prioritized vulnerabilities with evidence and remediation context.' },
      { id: 'attackgraph', label: 'Attack Graph', hint: 'Explore saved V2 chain relationships and source evidence.' },
      { id: 'compare', label: 'Compare', hint: 'Diff this scan against a previous one to validate improvements.' },
      { id: 'dynamic', label: 'Guided Activity Test', hint: 'Optional device test and retained ADB-shell evidence.' },
      { id: 'info', label: 'App Info', hint: 'Package identity, hashes, platform, and scan metadata.' },
    ],
  },
  {
    title: 'Evidence',
    items: [
      { id: 'codebrowser', label: 'Source Explorer', hint: 'Project file tree with security badges; the deep-link target for the Source & Security Explorer launchers.' },
      { id: 'source', label: 'Source Files', hint: 'Browse decompiled output and open files in the unified code viewer.' },
      { id: 'code', label: 'Code Analysis', hint: 'SAST-oriented issues grouped for code review.' },
      { id: 'manifest', label: 'Manifest', hint: 'Unified code view for manifest review and exported defaults.' },
      { id: 'strings', label: 'Strings', hint: 'Sensitive strings, hardcoded material, and extracted clues.' },
      { id: 'secrets', label: 'Secrets', hint: 'Embedded keys, credentials, and leak-prone configuration.' },
      { id: 'jwts', label: 'JWTs', hint: 'Auth artifacts that should be treated as active secrets.' },
      { id: 'ips', label: 'IPs', hint: 'Hardcoded infrastructure references and network exposure.' },
    ],
  },
  {
    title: 'Attack Surface',
    items: [
      { id: 'permissions', label: 'Permissions', hint: 'Declared permissions and dangerous capability scope.' },
      { id: 'surface', label: 'Attack Surface', hint: 'Activities, services, receivers, and providers.' },
      { id: 'exploit', label: 'Exploitability', hint: 'Attack paths, exploitability score, and high-risk component correlation.' },
      { id: 'browsable', label: 'Browsable', hint: 'Deeplinks and externally triggerable entry points.' },
      { id: 'endpoints', label: 'Endpoints', hint: 'Discovered URLs and API targets.' },
      { id: 'domains', label: 'Domains', hint: 'Domain intelligence and ownership signals.' },
      { id: 'api', label: 'Android API', hint: 'Sensitive platform API usage with linked files.' },
    ],
  },
  {
    title: 'Hardening',
    items: [
      { id: 'binary', label: 'Binaries', hint: 'Native library protection flags and hardening posture.' },
      { id: 'cert', label: 'Certificate', hint: 'Signing material, validity, and release hygiene.' },
      { id: 'apkid', label: 'App Protections', hint: 'Screen and debugger call evidence, plus compiler and protection indicators.' },
      { id: 'masvs', label: 'MASVS / OWASP', hint: 'Standards mapping for the issues already detected.' },
      { id: 'components', label: 'Vulnerable Components', hint: 'Bundled OSS libraries with matching CVEs from OSV.dev.' },
    ],
  },
  {
    title: 'Intelligence',
    items: [
      { id: 'trackers', label: 'Trackers', hint: 'Privacy-impacting SDKs and third-party telemetry.' },
      { id: 'sdks', label: 'SDKs', hint: 'Third-party packages and embedded frameworks.' },
      { id: 'emails', label: 'Emails', hint: 'Discovered contact strings or leaked addresses.' },
      { id: 'virustotal', label: 'VirusTotal', hint: 'Hash-based AV reputation check across 70+ engines.' },
    ],
  },
  {
    title: 'Data Flow',
    items: [
      { id: 'taint', label: 'Taint Flows', hint: 'Inter-procedural data-flow paths from user-controlled sources to sensitive sinks.' },
    ],
  },

]

export const QUICK_SECTION_IDS = new Set([
  'attackgraph',
  'dynamic',
  'dashboard',
  'findings',
  'codebrowser',
  'manifest',
  'surface',
  'cert',
  'info',
  'compare',
])

export const SECTION_MAP = SECTION_GROUPS.flatMap(group => group.items).reduce((acc, item) => {
  acc[item.id] = item
  return acc
}, {} as Record<string, SectionItem>)

export const SECTION_IDS = Object.keys(SECTION_MAP)

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']

// Centralized normalization — frontend must not assume the backend's case.
export const normalizeSeverity = (sev: unknown) => {
  if (sev == null) return 'info'
  const s = String(sev).trim().toLowerCase()
  return SEVERITY_ORDER.includes(s) ? s : 'info'
}

// Recompute a severity summary from a findings list. Safe default when the
// backend summary disagrees with the findings array (older scans, stale blobs).
export const deriveSeveritySummary = (findings: Finding[] = []) => {
  const out: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const f of findings) out[normalizeSeverity(f?.severity)] += 1
  return out
}

export const SEVERITY_META: Record<string, { label: string; text: string; bg: string; border: string; accent: string }> = {
  critical: { label: 'Critical', text: '#7F1D1D', bg: '#FEE2E2', border: '#FECACA', accent: '#7F1D1D' },
  high: { label: 'High', text: '#DC2626', bg: '#FEE2E2', border: '#FECACA', accent: '#DC2626' },
  medium: { label: 'Medium', text: '#F59E0B', bg: '#FEF3C7', border: '#FDE68A', accent: '#F59E0B' },
  low: { label: 'Low', text: '#10B981', bg: '#DCFCE7', border: '#BBF7D0', accent: '#10B981' },
  info: { label: 'Info', text: '#3B82F6', bg: '#DBEAFE', border: '#BFDBFE', accent: '#3B82F6' },
}

export const GRADE_META: Record<string, { label: string; color: string; bg: string }> = {
  A: { label: 'Excellent', color: '#10B981', bg: 'rgba(16, 185, 129, 0.14)' },
  B: { label: 'Strong', color: '#3B82F6', bg: 'rgba(59, 130, 246, 0.14)' },
  C: { label: 'Watchlist', color: '#F59E0B', bg: 'rgba(245, 158, 11, 0.14)' },
  D: { label: 'Weak', color: '#F97316', bg: 'rgba(249, 115, 22, 0.14)' },
  F: { label: 'Critical', color: '#DC2626', bg: 'rgba(220, 38, 38, 0.14)' },
}

export const SCAN_STAGES = [
  { id: 'queued', label: 'Queued' },
  { id: 'preparing', label: 'Prepare' },
  { id: 'decompiling', label: 'Decompile' },
  { id: 'analyzing', label: 'Analyze' },
  { id: 'finalizing', label: 'Finalize' },
  { id: 'completed', label: 'Complete' },
]

export const DEFAULT_STAGE = SCAN_STAGES[0]

export function getStageMeta(stageId = DEFAULT_STAGE.id) {
  return SCAN_STAGES.find(stage => stage.id === stageId) || DEFAULT_STAGE
}

export function looksLikeResults(payload: ScanPayload | null | undefined): payload is ScanResults {
  return Boolean(payload?.scan_id && (payload?.app_info || payload?.findings || payload?.score))
}

export async function readJsonResponse<T = ScanPayload>(response: Response): Promise<{ data: T | null; text: string }> {
  const text = await response.text()
  try {
    return { data: JSON.parse(text), text }
  } catch {
    return { data: null, text }
  }
}

export function normalizeHistoryEntry(entry: LegacyHistoryEntry = {}) {
  return {
    ...entry,
    app_name: entry.app_name || entry.filename || 'Untitled scan',
    pkg: entry.pkg || entry.package || '',
    grade: entry.grade || (entry.score as Score | undefined)?.grade || '',
    score: ((entry.score as Score | undefined)?.score ?? entry.score ?? 0) as number,
    ss: entry.ss || {
      critical: entry.s_critical || 0,
      high: entry.s_high || 0,
      medium: entry.s_medium || 0,
      low: entry.s_low || 0,
      info: entry.s_info || 0,
    },
    icon_data: entry.icon_data || entry.app_info?.icon_data || '',
    platform: entry.platform || 'android',
    timestamp: entry.scan_time || entry.created_at || entry.updated_at || '',
  }
}

export function loadLocalHistory(): LocalHistoryEntry[] {
  if (typeof window === 'undefined') return []
  try {
    const raw = JSON.parse(window.localStorage.getItem('ch') || '[]')
    return raw.map(normalizeHistoryEntry)
  } catch {
    return []
  }
}

export function saveScanSnapshot(results?: ScanResults | null) {
  if (typeof window === 'undefined' || !results?.scan_id) return

  try {
    const history = loadLocalHistory()
    const entry = normalizeHistoryEntry({
      scan_id: results.scan_id,
      app_name: results.app_name,
      platform: results.platform,
      grade: results.score?.grade,
      score: results.score?.score,
      ss: results.severity_summary,
      pkg: results.app_info?.package || '',
      icon_data: results.app_info?.icon_data || '',
      scan_time: results.scan_time,
      created_at: results.scan_time,
      filename: results.filename,
    })

    const nextHistory = [entry, ...history.filter(item => item.scan_id !== entry.scan_id)].slice(0, 10)
    window.localStorage.setItem('ch', JSON.stringify(nextHistory))
    // Tag the snapshot with a client-side save time so re-entries after a long
    // absence don't silently show stale triage / finding state.
    const snapshot = { ...results, __cached_at: Date.now() }
    window.localStorage.setItem(`cs_${results.scan_id}`, JSON.stringify(snapshot))
  } catch {
    // Ignore local persistence failures.
  }
}

// Snapshots older than this are discarded on read. The UI still fetches fresh
// results from the server on every entry — this TTL just prevents rendering an
// ancient cached view first if the fetch is slow.
const SNAPSHOT_TTL_MS = 15 * 60 * 1000

export function getStoredScan(scanId?: string): (ScanResults & { __cached_at?: number }) | null {
  if (typeof window === 'undefined' || !scanId) return null
  try {
    const raw = window.localStorage.getItem(`cs_${scanId}`)
    if (!raw) return null
    const parsed = JSON.parse(raw)
    const savedAt = parsed?.__cached_at
    if (savedAt && (Date.now() - savedAt) > SNAPSHOT_TTL_MS) {
      // Expired — drop it so the caller falls through to a clean fetch.
      try { window.localStorage.removeItem(`cs_${scanId}`) } catch { /* ignore */ }
      return null
    }
    return parsed
  } catch {
    return null
  }
}

// Section ids that should disappear from the sidebar when they have no data.
// NOTE: `components` (Vulnerable Components / CVE mapping) is intentionally NOT
// gated — we always show the section so users can confirm the scan ran the
// CVE analyzer, even when it found nothing (the section renders a friendly
// "No bundled components detected" empty state in that case).
const DATA_GATED_SECTIONS: Record<string, (results: ScanResults) => boolean> = {
  taint: results =>
    (results?.taint_flows?.length || 0) > 0 ||
    (results?.findings || []).some(f => f.source === 'TAINT'),
  virustotal: results =>
    !!(results?.virustotal || results?.vt_report),
}

export function getSectionGroups(viewMode = 'detailed', platform = '', results: ScanResults | null = null) {
  const plat = String(platform || '').toLowerCase()
  let groups = SECTION_GROUPS

  // Filter platform-specific groups
  if (plat) {
    groups = groups.filter(g => !g.platform || g.platform === plat)
    groups = groups.map(g => ({
      ...g,
      items: g.items.filter(item => !item.platform || item.platform === plat),
    })).filter(g => g.items.length > 0)
  }

  // Drop data-gated sections that have no data to show.
  if (results) {
    groups = groups.map(g => ({
      ...g,
      items: g.items.filter(item => {
        const gate = DATA_GATED_SECTIONS[item.id]
        return gate ? gate(results) : true
      }),
    })).filter(g => g.items.length > 0)
  }

  if (viewMode !== 'quick') return groups

  return groups.map(group => ({
    ...group,
    items: group.items.filter(item => QUICK_SECTION_IDS.has(item.id)),
  })).filter(group => group.items.length > 0)
}

export function getInitial(label = '') {
  const cleaned = String(label || '').replace(/[^a-z0-9]/gi, '').trim()
  return (cleaned[0] || 'C').toUpperCase()
}

export function getPlatformCode(platform = '', fallbackName = '') {
  const value = String(platform || '').toLowerCase()
  const filename = String(fallbackName || '').toLowerCase()
  if (value === 'cicd' || value === 'repository' || filename.endsWith('.zip')) return 'ZIP'
  return 'APK'
}

export function getPlatformLabel(_filename = '') {
  void _filename
  return 'Android APK'
}

export function formatDuration(ms?: number | null) {
  if (!Number.isFinite(ms) || ms! <= 0) return '—'
  if (ms! >= 1000) return `${(ms! / 1000).toFixed(1)}s`
  return `${Math.round(ms!)}ms`
}

export function formatFileSize(sizeMb: unknown) {
  if (!Number.isFinite(Number(sizeMb))) return '—'
  return `${Number(sizeMb).toFixed(1)} MB`
}

export function formatTimestamp(value?: string | number | Date | null) {
  if (!value) return 'Unknown time'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Unknown time'
  return date.toLocaleString([], {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

export function relativeTimestamp(value?: string | number | Date | null) {
  if (!value) return 'Recently'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Recently'

  const diffMs = date.getTime() - Date.now()
  const diffMinutes = Math.round(diffMs / 60000)

  if (Math.abs(diffMinutes) < 60) {
    const formatter = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
    return formatter.format(diffMinutes, 'minute')
  }

  const diffHours = Math.round(diffMinutes / 60)
  if (Math.abs(diffHours) < 24) {
    const formatter = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
    return formatter.format(diffHours, 'hour')
  }

  const diffDays = Math.round(diffHours / 24)
  const formatter = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
  return formatter.format(diffDays, 'day')
}

export function isQuickFinding(finding: Finding = {}) {
  const title = String(finding.title || '')
  return ['critical', 'high'].includes(finding.severity!) ||
    /Debuggable|Signature Scheme|Content Provider|Attack Chain|Session Recording|JWT|Certificate/i.test(title)
}

export function normLines(lines?: unknown, fallbackLine?: unknown) {
  const raw = Array.isArray(lines) ? lines : lines != null ? [lines] : fallbackLine ? [fallbackLine] : []
  return [...new Set(raw.map(value => Number(value)).filter(value => Number.isInteger(value) && value > 0))].sort((a, b) => a - b)
}

export function getEvidenceEntries(finding: Finding = {}) {
  const entries: { path: string; lines: number[]; snippet: string }[] = []
  const primaryPath = finding.file_path || ''
  const primaryLines = normLines(finding.file_evidence?.[0]?.lines, finding.line)

  ;(finding.file_evidence || []).forEach(entry => {
    if (!entry?.path) return
    entries.push({
      path: entry.path,
      lines: normLines(entry.lines),
      snippet: entry.snippet || '',
    })
  })

  if (entries.length === 0 && Array.isArray(finding.files)) {
    finding.files.forEach(path => {
      if (!path) return
      entries.push({
        path,
        lines: path === primaryPath ? primaryLines : [],
        snippet: path === primaryPath ? finding.snippet || '' : '',
      })
    })
  }

  if (entries.length === 0 && primaryPath) {
    entries.push({
      path: primaryPath,
      lines: primaryLines,
      snippet: finding.snippet || '',
    })
  }

  const seen = new Set()
  return entries.filter(entry => {
    const key = `${entry.path}|${entry.lines.join(',')}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

export function getPrimaryEvidence(finding: Finding = {}) {
  const entries = getEvidenceEntries(finding)
  return entries[0] || null
}

// Extensions that ONLY exist when jadx successfully decompiled the APK.
// smali (apktool), classes.dex string dumps (classes.dex.txt) and
// manifest/resource/xml/json all resolve from apktool/ or apk_extract/
// regardless of jadx, so they must stay viewable when jadx failed.
const JAVA_SOURCE_EXTS = ['.java', '.kt', '.kts']

// Binary artifacts (and their printable-strings dumps). Opening these in the
// source viewer shows unreadable binary noise, not decompiled source, so the
// View Code affordance is suppressed for them entirely.
const BINARY_DUMP_RE = /\.(dex|so|dylib|arsc|odex|vdex|oat)(\.txt)?$/i

/**
 * Decide whether the code viewer can resolve a given evidence path for a scan.
 *
 * Only Java/Kotlin source is produced exclusively by jadx; when jadx output is
 * unavailable (decompileInfo.tools_used has no 'jadx') those links would 404.
 * Everything else (smali, classes.dex.txt, xml, etc.) is still resolvable.
 *
 * Backward-compatible: when decompileInfo is missing (older scans, or callers
 * that don't pass it) we never hide a link we cannot prove is broken.
 */
export function canViewSource(path?: string | null, decompileInfo?: ScanResults['decompile_info']) {
  if (!path) return false
  const lower = String(path).toLowerCase()
  // Never offer to "view" a binary or its strings-dump — it isn't real source.
  if (BINARY_DUMP_RE.test(lower)) return false
  if (!decompileInfo) return true
  const dot = lower.lastIndexOf('.')
  const ext = dot >= 0 ? lower.slice(dot) : ''
  if (!JAVA_SOURCE_EXTS.includes(ext)) return true
  const tools = Array.isArray(decompileInfo.tools_used) ? decompileInfo.tools_used : []
  return tools.includes('jadx')
}

export function countLinkedFindings(findings: Finding[] = []) {
  return findings.filter(item => Boolean(getPrimaryEvidence(item)?.path)).length
}

export function getSeveritySummary(results: Partial<ScanResults> = {}) {
  return results.severity_summary || {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  }
}

export function getGradeMeta(grade?: string | null) {
  return GRADE_META[grade!] || { label: 'Ungraded', color: '#475569', bg: 'rgba(71, 85, 105, 0.14)' }
}

export function getTopFindings(findings: Finding[] = [], limit = 5) {
  return [...findings]
    .sort((a, b) => {
      const severityDiff = SEVERITY_ORDER.indexOf(a.severity!) - SEVERITY_ORDER.indexOf(b.severity!)
      if (severityDiff !== 0) return severityDiff
      return (b.exploitability || 0) - (a.exploitability || 0)
    })
    .slice(0, limit)
}
