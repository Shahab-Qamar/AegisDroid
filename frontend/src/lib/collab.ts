import type { Finding } from '../api/findings'
import type { CollaborationData } from '../api/collaboration'
export type CollabClient = ReturnType<typeof useCollab>
// Collaboration client — finding states, assignment, comments, suppression,
// sharing. Talks to the app-keyed backend so everything survives a rescan.
import { useCallback, useEffect, useState } from 'react'
import { apiFetch, getUser } from './auth'

// Stable occurrence identity — MUST match backend normalization.finding_key.
export function findingKey(f: Finding) {
  if (f.finding_key) return f.finding_key
  const rule = (f.rule_id || '').trim() ||
    (f.title || '').trim().replace(/\s+/g, '_').slice(0, 80) || 'unknown'
  const component = f.component || f.component_name
  // Legacy snapshots keep their rule-wide metadata until the API supplies a key.
  // Legacy fallback expects a component label; structured CVEs normally carry finding_key.
  return component ? `${rule}::${(component as string).replace(/\\/g, '/')}` : rule
}

// Resolve a saved summary reference without guessing among same-title occurrences.
export function resolveFindingReference(findings: Finding[], ref: Partial<Finding>) {
  const field = (['finding_key', 'canonical_id', 'id'] as const).find(key => ref[key])
  const matches = findings.filter(f => field ? f[field] === ref[field] : !!ref.title && f.title === ref.title)
  return matches.length === 1 ? matches[0] : undefined
}

// The six formal finding states (label + dot colour for badges).
export const FINDING_STATES = [
  { id: 'open',           label: 'Open',           color: '#9ca3af' },
  { id: 'confirmed',      label: 'Confirmed',      color: '#dc2626' },
  { id: 'need_review',    label: 'Need Review',    color: '#f59e0b' },
  { id: 'mitigated',      label: 'Mitigated',      color: '#10b981' },
  { id: 'accepted_risk',  label: 'Accepted Risk',  color: '#6366f1' },
  { id: 'false_positive', label: 'False Positive', color: '#9ca3af' },
]
export const STATE_META = Object.fromEntries(FINDING_STATES.map(s => [s.id, s]))
export const PRIORITIES = ['P1', 'P2', 'P3', 'P4']
export const SHARE_MODES = [
  { id: 'private', label: 'Private', hint: 'Only the owner and managers can view.' },
  { id: 'shared',  label: 'Shared',  hint: 'Any signed-in user with the link can view.' },
  { id: 'team',    label: 'Team',    hint: 'Visible to the whole team.' },
]

export function canWrite()  { return (getUser()?.role || 'analyst') !== 'readonly' }
export function canManage() { return ['admin', 'manager'].includes(getUser()?.role as string) }

// Minimal, safe markdown → HTML for comment bodies. Escapes first, then applies
// a small whitelist: **bold**, *italic*, `code`, [text](http…link), line breaks.
export function renderMarkdown(src = '') {
  const esc = src
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;')
  return esc
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
      '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
    .replace(/\n/g, '<br/>')
}

// ── Per-scan collaboration state hook ────────────────────────────────────────
export function useCollab(scanId?: string) {
  const [data, setData] = useState<CollaborationData>({ meta: {}, comments: {}, suppressions: [], share: { share_mode: 'team' } })
  const [loading, setLoading] = useState(true)

  const reload = useCallback(() => {
    if (!scanId) return
    apiFetch(`/api/scans/${scanId}/collab`)
      .then(r => (r.ok ? r.json() : null))
      .then(d => { if (d) setData(d) })
      .catch(() => {})
      .finally(() => setLoading(false))
  }, [scanId])

  useEffect(() => { reload() }, [reload])

  const setState = useCallback(async (f: Finding, state: string) => {
    if (f.finding_key_ambiguous) return false
    const key = findingKey(f)
    const r = await apiFetch(`/api/scans/${scanId}/findings/${encodeURIComponent(key)}/state`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ state }),
    })
    if (r.ok) setData(d => ({ ...d, meta: { ...d.meta, [key]: { ...(d.meta[key] || {}), state } } }))
    return r.ok
  }, [scanId])

  const assign = useCallback(async (f: Finding, { assignee, priority }: { assignee: string; priority: string }) => {
    if (f.finding_key_ambiguous) return false
    const key = findingKey(f)
    const r = await apiFetch(`/api/scans/${scanId}/findings/${encodeURIComponent(key)}/assign`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ assignee, priority }),
    })
    if (r.ok) {
      const next = await r.json()
      setData(d => ({ ...d, meta: { ...d.meta, [key]: { ...(d.meta[key] || {}), ...next } } }))
    }
    return r.ok
  }, [scanId])

  const addComment = useCallback(async (f: Finding, body: string) => {
    if (f.finding_key_ambiguous) return false
    const key = findingKey(f)
    const r = await apiFetch(`/api/scans/${scanId}/findings/${encodeURIComponent(key)}/comments`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ body }),
    })
    if (!r.ok) return false
    const c = await r.json()
    setData(d => ({ ...d, comments: { ...d.comments, [key]: [...(d.comments[key] || []), c] } }))
    return true
  }, [scanId])

  const suppress = useCallback(async ({ rule_id, file_pattern, reason }: { rule_id: string; file_pattern: string; reason: string }) => {
    const r = await apiFetch('/api/suppressions', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scan_id: scanId, rule_id, file_pattern, reason }),
    })
    if (r.ok) reload()
    return r.ok
  }, [scanId, reload])

  const unsuppress = useCallback(async (id: number) => {
    const r = await apiFetch(`/api/suppressions/${id}`, { method: 'DELETE' })
    if (r.ok) reload()
    return r.ok
  }, [reload])

  const setShare = useCallback(async (mode: string) => {
    const r = await apiFetch(`/api/scans/${scanId}/share`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ share_mode: mode }),
    })
    if (r.ok) {
      setData(d => ({ ...d, meta: {}, comments: {}, suppressions: [], legacy: undefined, share: { ...d.share, share_mode: mode } }))
      reload()
    }
    return r.ok
  }, [scanId, reload])

  return { collab: data, loading, reload, setState, assign, addComment, suppress, unsuppress, setShare }
}
