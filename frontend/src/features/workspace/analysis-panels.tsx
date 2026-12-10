import { NetworkHosts, networkHost } from './NetworkHosts'
import { Disclosure, Fields, MoreRows, SourceReference, safeExternal } from './ResearchDetails.tsx'
import { getEvidenceView, sourceNavigationPath } from './evidence-model.ts'
import { DependencyEvidence, JniEvidence, ReputationEvidence } from './IntelligenceEvidence.tsx'
import type { ReactNode, Dispatch, SetStateAction, MouseEvent } from 'react'
import type { ScanResults, BundledComponent, AppComponent } from '../../api/results'
import type { Finding, FileEvidence } from '../../api/findings'
import type { PanelProps } from '../../api/workspace'
import type { AiProvider, AiActionResult } from '../../api/ai'
type AnalysisProps = PanelProps & { scanId?: string }
type ComponentEntry = AppComponent
type CertIssue = NonNullable<NonNullable<ScanResults['certificate_workspace']>['issues']>[number]
interface ChatMessage { role: string; content: string; meta?: AiActionResult & { tokens?: number; token_estimate?: boolean; generation_ms?: number; evidence_used?: string[] } }
interface Conversation { chat_id: string; title?: string; message_count?: number }
// Phase 11.75 — deep-analysis workspace pages. Exposes EXISTING backend
// intelligence (certificate, network, manifest, components, android_api, apkid/
// behavior, compare history, AI analyst, source files). Presentation only.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ShieldCheck, ShieldAlert, Shield, Smartphone, Network, Award, Fingerprint, FileCode2, Boxes, Bug,
  Sparkles, FileText, ChevronRight, ArrowUpRight, Minus,
  MessageSquare, Plus, Trash2, Pencil, Send, ChevronDown, Cpu, Search,
} from 'lucide-react'
import { SEV_COLOR, normSev, SeverityTag, SoftTag, EmptyState, Metric } from './ui.tsx'
import { useWorkspaceNav } from './workspace-context.tsx'
import { fetchAiProviders, runFindingAction } from '../../lib/ai-providers.ts'
import { apiFetch } from '../../lib/auth'
import { loadLocalHistory, getStoredScan } from '../../lib/scan-data.ts'
import HardeningEvidence from './HardeningEvidence.tsx'
import { postureCard } from './android-posture-view.ts'
import './NativeLibraries.css'
import './InvestigationPanels.css'

function Rows({ items }: { items: [string, ReactNode][] }) {
  return (
    <div className="ws-kv">
      {items.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => (
        <div key={k} className="ws-kv__row"><span className="ws-kv__k">{k}</span><span className="ws-kv__v ws-mono">{v}</span></div>
      ))}
    </div>
  )
}

// ── Shared deep-analysis UI helpers (Phase 11.9) ────────────────────────────
const RISK_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4, none: 5, normal: 5, dangerous: 1, signature: 3 }

// "Show N more" pager — keeps long lists bounded but fully reachable.
function Pager({ count, limit, setLimit, step = 50 }: { count: number; limit: number; setLimit: Dispatch<SetStateAction<number>>; step?: number }) {
  if (count <= limit) return null
  return (
    <button type="button" className="ws-btn ws-btn--sm" style={{ marginTop: 12 }} onClick={() => setLimit(l => l + step)}>
      Show {Math.min(step, count - limit)} more · {count - limit} remaining
    </button>
  )
}

// Filter chips that double as a counted segmented control.
function Chips({ value, onChange, options }: { value: string; onChange: (value: string) => void; options: (string | { id: string; label: string; count?: number })[] }) {
  return (
    <>
      {options.map(o => {
        const id = typeof o === 'string' ? o : o.id
        const label = typeof o === 'string' ? o : o.label
        const n = typeof o === 'string' ? null : o.count
        return (
          <button key={id} type="button" className={`ws-chip${value === id ? ' is-active' : ''}`} onClick={() => onChange(id)}>
            {label}{n !== null && n !== undefined ? <span className="ws-muted"> {n}</span> : null}
          </button>
        )
      })}
    </>
  )
}

// Reference-grade permission → MASVS category map (deterministic, not a finding).
const PERM_MASVS: [RegExp, string][] = [
  [/LOCATION/i, 'MASVS-PRIVACY-1'],
  [/CONTACTS|CALENDAR|SMS|CALL_LOG|READ_PHONE|PHONE_STATE|CALL/i, 'MASVS-PRIVACY-1'],
  [/CAMERA|RECORD_AUDIO|MICROPHONE/i, 'MASVS-PRIVACY-1'],
  [/EXTERNAL_STORAGE|MANAGE_EXTERNAL|MEDIA/i, 'MASVS-STORAGE-2'],
  [/INTERNET|NETWORK_STATE|WIFI/i, 'MASVS-NETWORK-1'],
  [/ACCESSIBILITY|BIND_DEVICE_ADMIN|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL/i, 'MASVS-PLATFORM-1'],
  [/BIOMETRIC|USE_FINGERPRINT/i, 'MASVS-AUTH-2'],
]
function permMasvs(p: string) { for (const [rx, m] of PERM_MASVS) if (rx.test(p)) return m; return '' }

// Reference-grade Android API category → risk level (deterministic).
const API_RISK: [RegExp, string][] = [
  [/runtime|exec|command|process/i, 'high'],
  [/reflection|dexload|dynamic|jar loading/i, 'high'],
  [/webview/i, 'high'],
  [/crypto|keystore|cipher|certificate/i, 'medium'],
  [/ssl|trust/i, 'medium'],
  [/content provider|shared preferences|sqlite/i, 'medium'],
  [/storage|read file|write file/i, 'medium'],
  [/location|gps|cell|contacts|camera|sms|phone|installed app|accessibility|device admin/i, 'medium'],
  [/intent|ipc|broadcast/i, 'low'],
  [/notification|clipboard|base64|http|network|wifi/i, 'low'],
]
function apiRisk(cat: string) { for (const [rx, r] of API_RISK) if (rx.test(cat)) return r; return 'info' }

// ───────────────────────────── Permissions ───────────────────────────────
const PROT_LABEL: Record<string, string> = { dangerous: 'Dangerous', signature: 'Signature', normal: 'Normal', unknown: 'Unknown' }
const PROT_RISK: Record<string, string> = { dangerous: 'high', signature: 'low', normal: 'info', unknown: 'info' }

export function PermissionsPanel({ results, onOpenCode }: AnalysisProps) {
  // Merge the workspace view (type/desc/usage) with classified severities.
  const classified = (results.permissions || {}).classified || []
  const sevByPerm: Record<string, string | undefined> = {}
  classified.forEach(p => { if (p.permission) sevByPerm[p.permission!] = p.severity })
  const base: NonNullable<ScanResults['permissions_workspace']> = results.permissions_workspace
    || classified.map(p => ({
      permission: p.permission, short_name: p.short_name || (p.permission || '').split('.').pop(),
      type: p.status || 'normal', description: p.description || '', used_in_files: [], findings: [],
    }))
  const all = base.map(p => ({
    ...p,
    risk: sevByPerm[p.permission!] || PROT_RISK[p.type!] || 'info',
    masvs: permMasvs(p.permission || ''),
  }))

  const [q, setQ] = useState('')
  const [group, setGroup] = useState('all')
  const [sort, setSort] = useState('risk')
  const [limit, setLimit] = useState(50)

  if (!all.length) return <EmptyState title="No permissions declared" body="This package's manifest requests no permissions, so there is nothing to classify." />

  const counts = all.reduce<Record<string, number>>((m, p) => { m[p.type!] = (m[p.type!] || 0) + 1; return m }, {})
  let rows = all.filter(p => group === 'all' || p.type === group)
  rows = rows.filter(p => !q || `${p.permission} ${p.description} ${p.masvs}`.toLowerCase().includes(q.toLowerCase()))
  rows = [...rows].sort((a, b) => sort === 'name'
    ? (a.short_name || '').localeCompare(b.short_name || '')
    : (RISK_RANK[a.risk] ?? 4) - (RISK_RANK[b.risk] ?? 4))

  return (
    <div>
      <div className="ws-section__head"><h1>Permissions</h1><span className="ws-muted">{all.length}</span></div>
      <div className="ws-metrics ws-section">
        <Metric label="Total" value={all.length} />
        <Metric label="Dangerous" value={counts.dangerous || 0} />
        <Metric label="Signature" value={counts.signature || 0} />
        <Metric label="Normal" value={counts.normal || 0} />
      </div>
      <div className="ws-toolbar">
        <input className="ws-input" placeholder="Search permissions, MASVS…" value={q} onChange={e => { setQ(e.target.value); setLimit(50) }} style={{ minWidth: 260 }} />
        <Chips value={group} onChange={v => { setGroup(v); setLimit(50) }} options={[
          { id: 'all', label: 'All', count: all.length },
          { id: 'dangerous', label: 'Dangerous', count: counts.dangerous || 0 },
          { id: 'signature', label: 'Signature', count: counts.signature || 0 },
          { id: 'normal', label: 'Normal', count: counts.normal || 0 },
        ]} />
        <span className="ws-muted" style={{ marginLeft: 'auto', fontSize: 12 }}>Sort</span>
        <Chips value={sort} onChange={setSort} options={[{ id: 'risk', label: 'Risk' }, { id: 'name', label: 'Name' }]} />
      </div>

      {rows.length ? rows.slice(0, limit).map((p, i) => (
        <div key={i} className="ws-card ws-card--pad" style={{ marginBottom: 8 }}>
          <div className="ws-permhead">
            <span className={`ws-perm ws-perm--${p.type}`}>{PROT_LABEL[p.type!] || p.type}</span>
            <b style={{ fontSize: 14 }}>{p.short_name}</b>
            <SeverityTag severity={p.risk} compact />
            {p.masvs ? <SoftTag title="MASVS category (reference mapping)">{p.masvs}</SoftTag> : null}
            <span className="ws-mono ws-muted ws-permpkg" title={p.permission}>{p.permission}</span>
          </div>
          {p.description ? <p style={{ fontSize: 13, marginTop: 6 }}>{p.description}</p> : null}
          {(p.evidence || []).length ? (
            <div style={{ marginTop: 8 }}>
              <div className="ws-block__label">{p.reference_count || p.evidence!.length} reference{(p.reference_count || p.evidence!.length) !== 1 ? 's' : ''} in source{p.evidence!.length > 1 ? ' · navigable with Prev/Next' : ''}</div>
              {(() => {
                // Build one navigable evidence set so View Code gets Prev/Next
                // across the permission's distinct reference locations.
                const evList = p.evidence!.map(e => ({
                  path: e.path, lines: e.line ? [e.line] : [], snippet: e.snippet,
                  source: 'permission reference', highlightLine: e.line || undefined, approximate: !e.line,
                }))
                return p.evidence!.slice(0, 8).map((e, j) => (
                  <div key={j} className="ws-file" onClick={() => onOpenCode!(e.path, e.line ? [e.line] : [], { snippet: e.snippet, source: 'permission reference', highlightLine: e.line, approximate: !e.line, evidence: evList, index: j })}>
                    <FileCode2 size={12} className="ws-muted" />
                    <span className="ws-file__path" title={e.path}>{e.path}{e.line ? `:${e.line}` : ''}</span>
                    <ChevronRight size={12} className="ws-muted" />
                  </div>
                ))
              })()}
            </div>
          ) : (p.used_in_files || []).length ? (
            <div style={{ marginTop: 8 }}>
              <div className="ws-block__label">Used in {p.used_in_files!.length} file(s)</div>
              {p.used_in_files!.slice(0, 8).map((f, j) => (
                <div key={j} className="ws-file" onClick={() => onOpenCode!(f, [])}><FileCode2 size={12} className="ws-muted" /><span className="ws-file__path" title={f}>{f}</span></div>
              ))}
            </div>
          ) : null}
          {(p.findings || []).length ? (
            <div style={{ marginTop: 8 }}>
              <div className="ws-block__label">Related findings</div>
              {p.findings!.map((t, j) => <div key={j} className="ws-mcontrol"><ShieldAlert size={12} style={{ color: SEV_COLOR.medium }} /> {t}</div>)}
            </div>
          ) : null}
        </div>
      )) : <EmptyState title="No matching permissions" body="No permissions match the current search/filter. Clear filters to see all." />}
      <Pager count={rows.length} limit={limit} setLimit={setLimit} />
    </div>
  )
}

// ───────────────────────── Android Security posture ──────────────────────
const POSTURE_LABELS: Record<string, string> = {
  debuggable: 'Debuggable', allowBackup: 'Allow Backup', minSdk: 'Min SDK', targetSdk: 'Target SDK',
  cleartextTraffic: 'Cleartext Traffic', networkSecurityConfig: 'Network Security Config',
  signatureScheme: 'Signature Scheme', janusRisk: 'Janus Risk', backupRisk: 'Backup Risk',
  legacyAndroidSupport: 'Legacy Android Support', installationOnOldVersions: 'Installs on Old Versions',
  rootDetection: 'Root Detection', fridaDetection: 'Frida Detection',
  screenshotProtection: 'Screenshot Protection', certificatePinning: 'Certificate Pinning',
}
function postureText(v: string | number | boolean | string[] | { state?: string; value?: string | boolean } | null | undefined) {
  if (Array.isArray(v)) return v.length ? v.join(', ') : '—'
  if (v === true) return 'Yes'; if (v === false) return 'No'
  if (v && typeof v === 'object') return postureText(v.state ?? v.value ?? null)
  return v === null || v === undefined ? 'Not assessed' : String(v)
}
const POSTURE_GROUPS = [
  { title: 'Application security', icon: Shield, section: 'manifest', keys: ['debuggable', 'allowBackup', 'backupRisk'] },
  { title: 'Platform compatibility', icon: Smartphone, keys: ['minSdk', 'targetSdk', 'legacyAndroidSupport', 'installationOnOldVersions'] },
  { title: 'Network security', icon: Network, section: 'network', keys: ['cleartextTraffic', 'networkSecurityConfig', 'certificatePinning'] },
  { title: 'Signing integrity', icon: Award, section: 'certificate', keys: ['signatureScheme', 'janusRisk'] },
  { title: 'Runtime protections', icon: Fingerprint, keys: ['rootDetection', 'fridaDetection', 'screenshotProtection'] },
]
const POSTURE_MATCHES: Record<string, RegExp> = {
  rootDetection: /root detection|rootbeer/i, fridaDetection: /frida|instrumentation/i, screenshotProtection: /flag_secure|screenshot/i,
}
const POSTURE_STATUS = { risk: 'High risk', warn: 'Review', good: 'OK', observed: 'Observed', unknown: 'Not assessed' }

export function AndroidPosturePanel({ results, onOpenCode, onOpenFinding, onOpenSection }: AnalysisProps) {
  const ap = results.android_posture
  if (!ap || !Object.keys(ap).length) return <EmptyState title="Android posture unavailable" body="This scan predates the Android posture workspace or is not an Android app." />
  const sameBackup = ap.allowBackup && ap.backupRisk && ap.allowBackup.value === ap.backupRisk.value && ap.allowBackup.risk === ap.backupRisk.risk
  const groups = POSTURE_GROUPS.map(group => ({
    ...group,
    rows: group.keys.filter(key => key in ap && !(sameBackup && key === 'backupRisk')).map(key => {
      const item = postureCard(key, results)
      const { value, risk } = item
      const observed = value === 'Label match recorded' || value === 'Pin-set recorded' || (key === 'networkSecurityConfig' && value === true)
      const status = value == null || value === '' || (Array.isArray(value) && !value.length) ? 'unknown'
        : risk === 'risk' ? 'risk' : observed ? 'observed' : risk === 'good' ? 'good' : 'warn'
      return { ...item, key, status } as const
    }),
  })).filter(group => group.rows.length)
  const rows = groups.flatMap(group => group.rows)
  const priority = (group: typeof groups[number]) => group.rows.some(row => row.status === 'risk') ? 0 : 1

  return <section className="android-security">
    <div className="ws-section__head"><h1>Android Security</h1></div>
    <div className="android-counts">
      {Object.entries(POSTURE_STATUS).map(([status, label]) => <div key={status} data-state={status}>
        <span>{label}</span><strong>{rows.filter(row => row.status === status).length}</strong>
      </div>)}
    </div>
    <p className="ws-muted">Select a check to inspect its evidence. Review items need manual confirmation. Observed signals do not verify runtime protection.</p>
    <div className="android-groups">
      {groups.sort((a, b) => priority(a) - priority(b)).map(group => <section className="ws-card" key={group.title}>
        <header><h2><group.icon size={20} aria-hidden="true" />{group.title}</h2>
          {group.section && onOpenSection && <button type="button" onClick={() => onOpenSection(group.section!)}>Open {group.section} <ArrowUpRight size={14} /></button>}
        </header>
        {group.title === 'Runtime protections' && <p className="ws-muted">Based on finding titles and categories. A missing match leaves the protection unassessed.</p>}
        {group.rows.map(({ key, status, value, reason, source }) => {
          const pattern = POSTURE_MATCHES[key]
          const matches = pattern && value === 'Label match recorded' ? (results.findings || []).filter(f => pattern.test(`${f.title} ${f.category}`)) : []
          const detail = ({
            legacyAndroidSupport: 'Derived from a minimum SDK below API 24.',
            installationOnOldVersions: 'Derived from a minimum SDK below API 21.',
            signatureScheme: 'Signing schemes recorded in the certificate analysis.',
            janusRisk: 'Based on the saved certificate assessment or signing schemes.',
            minSdk: 'Minimum Android API level recorded for this app.',
            targetSdk: 'Android API level targeted by this app.',
          } as Record<string, string>)[key]
          return <details key={key} data-state={status}>
            <summary><span>{POSTURE_LABELS[key]}</span><strong>{status === 'unknown' ? '—' : postureText(value)}</strong>
              <span className="android-state">{POSTURE_STATUS[status]}</span><ChevronRight size={15} />
            </summary>
            <div className="android-proof">
              <p>{pattern ? matches.length ? 'Related finding labels' : 'No matching finding is available in this result.' : reason || detail || 'No further details recorded.'}</p>
              {source && onOpenCode && <button type="button" className="ws-btn ws-btn--sm" onClick={() => onOpenCode(source.file, [], {
                source: 'Android configuration', ...(source.snippet ? { snippet: source.snippet, approximate: true } : {}),
              })}><FileCode2 size={14} />{source.label}</button>}
              {matches.map((f, i) => onOpenFinding ? <button type="button" key={i} onClick={() => onOpenFinding(f)}>{f.title || f.category}<ArrowUpRight size={14} /></button> : <span key={i}>{f.title || f.category}</span>)}
            </div>
          </details>
        })}
      </section>)}
    </div>
  </section>
}

// ───────────────────────────── Taint Flows ───────────────────────────────
export function TaintFlowPanel({ results, onOpenCode }: AnalysisProps) {
  // Prefer taint_graph (carries file/line/risk); fall back to taint_flows.
  // The card severity MUST be the CALIBRATED risk (flow.risk), so it agrees with the finding
  // severity a reader is verifying against — calibrate_flow_severity is explicit that every
  // consumer reads flow.risk, never the raw sink severity. The old `sink_sev || risk` inverted
  // this: e.g. getString->startActivity is sink_sev=medium but calibrated risk=low, so the card
  // showed MEDIUM while the model says LOW. Prefer the calibrated value; sink_sev is only a
  // last-resort fallback for a legacy flow that lacks risk.
  const graph = results.taint_graph || []
  const flat = (results.taint_flows || []).map(t => ({ ...t, risk: t.risk || t.sink_sev }))
  const flows: (NonNullable<ScanResults['taint_graph']>[number] & NonNullable<ScanResults['taint_flows']>[number])[] = graph.length ? graph : flat
  const execution = results.scan_metrics?.taint || results.scan_metrics?.modules?.taint_analysis
  const [q, setQ] = useState('')
  const [risk, setRisk] = useState('all')
  const [limit, setLimit] = useState(25)

  if (!flows.length) return <EmptyState title={execution?.error ? 'Data flow analysis failed' : execution?.ran === false ? 'Data flow analysis not completed' : execution?.ran === true ? 'No taint flows detected' : 'Data flow execution not recorded'} body={execution?.error || execution?.reason || (execution?.ran === true ? 'No source-to-sink paths were reported within this analysis budget. This is not proof that no vulnerable flows exist.' : 'No flows are recorded. Successful engine execution has not been established for this scan.')} />

  const riskCounts = flows.reduce<Record<string, number>>((m, t) => { const r = normSev(t.risk); m[r] = (m[r] || 0) + 1; return m }, {})
  const ql = q.trim().toLowerCase()
  let rows = flows.filter(t => risk === 'all' || normSev(t.risk) === risk)
  rows = rows.filter(t => !ql || `${t.source} ${t.sink} ${t.source_cat} ${t.sink_cat} ${t.file || ''} ${t.class_name || ''}`.toLowerCase().includes(ql))
  rows = [...rows].sort((a, b) => (RISK_RANK[normSev(a.risk)] ?? 4) - (RISK_RANK[normSev(b.risk)] ?? 4))

  return (
    <div>
      <div className="ws-section__head"><h1>Data Flow Analysis</h1><span className="ws-muted">{flows.length} flow{flows.length !== 1 ? 's' : ''}</span></div>
      <p className="ws-muted" style={{ marginTop: -4, marginBottom: 12, maxWidth: 760 }}>
        How sensitive data moves through the app — from where it's read (the <b>source</b>) to where it ends up (the <b>sink</b>).
      </p>
      <div className="ws-metrics ws-section">
        <Metric label="Total flows" value={flows.length} />
        <Metric label="High" value={(riskCounts.high || 0) + (riskCounts.critical || 0)} />
        <Metric label="Medium" value={riskCounts.medium || 0} />
        <Metric label="Low / Info" value={(riskCounts.low || 0) + (riskCounts.info || 0)} />
      </div>
      <div className="ws-toolbar">
        <input className="ws-input" placeholder="Search source, sink, file…" value={q} onChange={e => { setQ(e.target.value); setLimit(25) }} style={{ minWidth: 280 }} />
        <Chips value={risk} onChange={v => { setRisk(v); setLimit(25) }} options={[
          { id: 'all', label: 'All' },
          { id: 'high', label: 'High', count: riskCounts.high || 0 },
          { id: 'medium', label: 'Medium', count: riskCounts.medium || 0 },
          { id: 'low', label: 'Low', count: riskCounts.low || 0 },
        ]} />
      </div>

      {rows.length ? (
        <>
          {rows.slice(0, limit).map((t, i) => {
            const mids = (t.call_chain || []).slice(1, -1)
            // `file` is sometimes a class descriptor (line 0), not a resolvable path.
            const isPath = sourceNavigationPath(t.file)
            const classLabel = t.class_name || (t.file && !isPath ? t.file : '')
            const members = (results.findings || []).filter(f => t.source && t.sink && f.taint_flow?.source === t.source && f.taint_flow?.sink === t.sink)
            const selected = members.length === 1 ? getEvidenceView(members[0]).primary : null
            const proof: FileEvidence | null | undefined = t.evidence_view?.primary
            const proofPath = sourceNavigationPath(proof?.file)
            const sameProof = proofPath && selected && !proof?.artifact && !proof?.binary
              && selected.file === proof?.file && selected.line === proof?.line && selected.snippet === (proof?.snippet || '')
            const target = isPath ? { file: isPath, line: t.line, snippet: t.snippet, approximate: !t.line }
              : sameProof ? { file: proofPath, line: proof?.line, snippet: proof?.snippet, approximate: proof?.approximate || !proof?.line } : null
            return (
              <div key={i} className="ws-chain">
                <div className="ws-chain__head">
                  <SeverityTag severity={t.risk} />
                  <span className="ws-chain__title">{t.source_cat || 'Source'} → {t.sink_cat || 'Sink'}</span>
                  {t.call_site_count! > 1 ? <SoftTag title="Distinct call sites collapsed into this source→sink pair">{t.call_site_count} call sites</SoftTag> : null}
                  {t.confidence ? <SoftTag title="Confidence">{t.confidence}</SoftTag> : null}
                  {target && onOpenCode ? <button type="button" className="ws-btn ws-btn--sm" style={{ marginLeft: 'auto' }} onClick={() => onOpenCode(target.file, target.line ? [target.line] : [], { source: 'taint evidence', highlightLine: target.line, snippet: target.snippet, approximate: target.approximate })}><FileCode2 size={13} /> {target.file.split('/').pop()}{target.line ? `:${target.line}` : ''}</button> : null}
                </div>
                {/* Plain-English summary — meaning before mechanism. */}
                {t.plain_summary ? <div style={{ fontSize: 13.5, marginTop: 6, maxWidth: 720 }}>{t.plain_summary}</div> : null}
                {classLabel ? <div className="ws-muted ws-mono" style={{ fontSize: 12, marginTop: 4 }}>{String(classLabel).replace(/;$/, '')}{t.method_name ? `.${t.method_name}` : ''}</div> : null}
                <div className="ws-timeline" style={{ marginTop: 12 }}>
                  <Step kind="Source" label={t.source} tip={t.source_explainer} />
                  {mids.length ? mids.map((c, j) => <Step key={j} kind="Transformation" label={c} />)
                    : <Step kind="Transformation" label={"Intermediate chain details not recorded"} />}
                  <Step kind="Sink" label={t.sink} tip={t.sink_explainer} last exposure />
                </div>
                <Disclosure title={`Recorded call sites (${t.call_sites?.length ?? 0}) and verification limits`}>{() => <>
                  <p className="ws-muted">{t.verifiable == null ? 'Verification status not recorded.' : t.verifiable ? 'Source mapping recorded; runtime execution is unverified.' : 'Source mapping is not verifiable.'} {t.obfuscation_note}</p>
                  <MoreRows rows={t.call_sites || []} render={(site, j) => <div className="ws-block" key={j}><SourceReference file={site.file} line={site.line} onOpenCode={onOpenCode} /><p>{site.owner_type || 'Unknown owner'} · {site.method_name || 'Method not recorded'}</p><p className="ws-mono" style={{ overflowWrap: 'anywhere' }}>{(site.call_chain || []).join(' → ')}</p></div>} />
                </>}</Disclosure>
                {/* Why it matters — subtle, plain-English risk explanation. */}
                {t.why_it_matters ? (
                  <div className="ws-muted" style={{ fontSize: 12.5, marginTop: 10, lineHeight: 1.5 }}>
                    <b>Why it matters:</b> {t.why_it_matters}
                  </div>
                ) : null}
                {(t.call_chain || []).length ? (
                  <div style={{ marginTop: 10 }}>
                    <div className="ws-block__label">Call chain</div>
                    <div className="ws-mono ws-muted" style={{ fontSize: 11.5, lineHeight: 1.7, wordBreak: 'break-word' }}>
                      {t.call_chain!.join('  →  ')}
                    </div>
                  </div>
                ) : null}
              </div>
            )
          })}
          <Pager count={rows.length} limit={limit} setLimit={setLimit} step={25} />
        </>
      ) : <EmptyState title="No matching flows" body="No taint flows match the current search/filter." />}
    </div>
  )
}
function Step({ kind, label, last, exposure, tip }: { kind: string; label?: string; last?: boolean; exposure?: boolean; tip?: string }) {
  return (
    <div className="ws-step">
      <div className="ws-step__rail">
        <span className={`ws-step__node${exposure ? ' ws-step__node--exposure' : ''}`} />
        {!last ? <span className="ws-step__line" /> : null}
      </div>
      <div className="ws-step__body">
        <div className="ws-step__kind">{kind}</div>
        <div className="ws-step__label ws-mono" title={tip || undefined}>
          {label}
          {tip ? (
            <span
              role="img"
              aria-label={tip}
              title={tip}
              tabIndex={0}
              style={{ marginLeft: 6, cursor: 'help', fontSize: 11, opacity: 0.6, borderBottom: '1px dotted currentColor' }}
            >?</span>
          ) : null}
        </div>
      </div>
    </div>
  )
}

// ───────────────────────────── Certificate ───────────────────────────────
export function CertificatePanel({ results, onOpenCode }: AnalysisProps) {
  const c = results.certificate || {}
  const cw = results.certificate_workspace || {}
  const schemes = cw.signature_schemes?.length ? cw.signature_schemes : c.scheme?.length ? c.scheme : c.schemes || []
  if (!c.available && !schemes.length && !Object.keys(cw).length) {
    return <EmptyState title="No certificate data" body={c.unavailable_reason || 'Signing certificate could not be extracted for this package.'} />
  }
  const algo = cw.algorithm || c.signature_algo
  const keySize = cw.key_size || c.key_size
  const keyType = cw.key_type || c.key_type || ''
  const keyAlgo = /rsa/i.test(keyType) ? 'RSA' : /ec|ecdsa|elliptic/i.test(keyType) ? 'ECC' : /dsa/i.test(keyType) ? 'DSA' : keyType
  const subj = cw.subject || Object.entries(c.subject || {}).map(([k, v]) => `${k}=${v}`).join(', ')
  const issuer = cw.issuer || Object.entries(c.issuer || {}).map(([k, v]) => `${k}=${v}`).join(', ')
  const validFrom = cw.valid_from || c.valid_from
  const validTo = cw.valid_to || c.valid_to
  const origin = cw.origin || c.origin
  const parsed = c.available !== false && !c.parse_error
  // Workspace false flags may be coerced defaults; require raw supporting metadata for a passing check.
  const debugCert = c.debug_cert === true || cw.debug_cert === true ? true
    : parsed && Object.keys(c.subject || {}).length && c.debug_cert === false ? false : undefined
  const expired = c.expired === true || cw.expired === true ? true
    : parsed && validTo && c.expired === false ? false : undefined
  const selfSigned = cw.self_signed === true || c.self_signed === true ? true
    : parsed && subj && issuer && c.self_signed === false ? false : undefined
  const janus = c.janus_risk === true || c.security_overview?.janus_risk === true || cw.janus_possible === true ? true
    : parsed && schemes.length ? c.janus_risk ?? c.security_overview?.janus_risk ?? cw.janus_possible : undefined
  const sha1Used = algo ? /sha[-\s]?1/i.test(algo) : undefined
  const md5Used = algo ? /md5/i.test(algo) : undefined
  const fingerprints = [
    ['SHA-256', cw.sha256 || c.sha256_fingerprint || c.sha256],
    ['SHA-1', cw.sha1 || c.sha1_fingerprint || c.sha1],
    ['SHA-512', cw.sha512 || c.sha512_fingerprint || c.sha512],
    ['MD5', cw.md5 || c.md5 || c.md5_fingerprint],
  ].filter((item): item is [string, string] => Boolean(item[1]))
  const issues = [...(cw.issues || [])].sort((a, b) => (RISK_RANK[a.severity!] ?? 4) - (RISK_RANK[b.severity!] ?? 4))
  const certFindings = cw.findings || (results.findings || []).filter(f => f.rule_id?.startsWith('cert_')).map(f => f.title || f.rule_id!)
  const detectedSchemes = ['v1', 'v2', 'v3', 'v4'].filter(v => schemes.some(s => String(s).toLowerCase() === v) || c.security_overview?.[v as 'v1' | 'v2' | 'v3' | 'v4']?.enabled === true)

  return (
    <div className="certificate-panel investigation-panel">
      <header className="investigation-header">
        <div><span className="investigation-eyebrow">Package signing</span><h1>Certificates</h1><p>Signing identity, retained evidence and the saved certificate assessment.</p></div>
        <SoftTag>Saved analysis</SoftTag>
      </header>
      <div className="ws-callout certificate-scope">Certificate extraction and scheme detection do not verify APK signature integrity or publisher trust. Check statuses describe this saved scan.</div>
      {c.parse_error ? <div className="ws-callout">Certificate extraction was incomplete. Missing checks remain unassessed.</div> : null}
      <div className="investigation-metrics certificate-metrics">
        <Metric label="Certificate algorithm" value={algo || 'Not recorded'} />
        <Metric label="Public key" value={keySize && keySize > 0 ? `${keyAlgo || 'Unknown'} · ${keySize}-bit` : 'Not recorded'} />
        <Metric label="Detected schemes" value={detectedSchemes.length ? detectedSchemes.map(s => s.toUpperCase()).join(' · ') : 'Not recorded'} />
        <Metric label="Saved issue details" value={cw.issues ? cw.issues.length : 'Not recorded'} sub="Includes informational observations" />
      </div>
      <section className="ws-card ws-card--pad" aria-label="Signature scheme evidence">
        <h2>Signature Schemes</h2>
        <div className="certificate-schemes">
          {(['v1', 'v2', 'v3', 'v4'] as const).map(v => {
            const detected = detectedSchemes.includes(v)
            const observedAbsent = parsed && c.security_overview?.[v]?.enabled === false
            return <div key={v} className={`ws-scheme${detected ? ' is-on' : ''}`} data-status={detected ? 'detected' : 'unrecorded'}>
              <strong>APK Signature {v.toUpperCase()}</strong><span>{detected ? 'Detected' : observedAbsent ? 'Not observed' : 'Not recorded'}</span>
            </div>
          })}
        </div>
        <p className="ws-muted">V4 may be indicated by an accompanying .idsig file. A detected scheme is not a successful cryptographic verification.</p>
        <details className="certificate-evidence"><summary>View extraction evidence</summary>
          <Rows items={[["Origin", origin || 'Not recorded'], ["Certificate signature algorithm", algo || 'Not recorded'], ["Parse error", c.parse_error]]} />
          {origin?.startsWith('META-INF/') && onOpenCode ? <button type="button" className="ws-btn ws-btn--sm" onClick={() => onOpenCode(origin)}>Open certificate file</button> : null}
        </details>
      </section>
      <div className="ws-two certificate-identity-grid">
        <section className="ws-card ws-card--pad" aria-label="Certificate identity">
          <h2>Identity</h2>
          <div className="ws-cert-identity"><Rows items={[
            ['Subject', subj || 'Not recorded'], ['Issuer', issuer || 'Not recorded'], ['Serial', cw.serial || c.serial || 'Not recorded'],
            ['Signature algorithm', algo || 'Not recorded'], ['Key algorithm', keyAlgo || 'Not recorded'],
            ['Key size', keySize && keySize > 0 ? `${keySize}-bit` : 'Not recorded'],
            ['Subject matches issuer', selfSigned === undefined ? 'Not assessed' : selfSigned ? 'Yes · reported as self-signed' : 'No'],
            ['Valid from', validFrom || 'Not recorded'], ['Valid to', validTo || 'Not recorded'],
          ]} /></div>
        </section>
        <section className="ws-card ws-card--pad" aria-label="Certificate fingerprints">
          <h2>Fingerprints</h2>
          {fingerprints.length ? <div className="ws-cert-fingerprints">{fingerprints.map(([label, value]) => <div key={label}>
            <div className="ws-cert-fingerprints__head"><b>{label}</b><button type="button" className="ws-btn ws-btn--sm" aria-label={`Copy ${label} fingerprint`} onClick={() => navigator.clipboard.writeText(value)}>Copy</button></div><code>{value}</code>
          </div>)}</div> : <p className="ws-muted">No fingerprints retained in this scan.</p>}
          <p className="ws-muted certificate-fingerprint-note">Fingerprints identify the certificate; a SHA-1 or MD5 fingerprint does not mean that hash was used to sign the APK.</p>
        </section>
      </div>
      <section className="ws-card ws-card--pad" aria-label="Certificate checks">
        <h2>Recorded Checks</h2>
        <div className="certificate-checks">
          <AssessRow ok={debugCert === undefined ? undefined : !debugCert} good="No debug-certificate indicator recorded" bad="Debug certificate indicator recorded" unknown="Debug certificate not assessed" />
          <AssessRow ok={expired === undefined ? undefined : !expired} good="Expiry not flagged in saved scan" bad="Certificate flagged as expired" unknown="Expiry not assessed" />
          <AssessRow ok={janus === undefined ? undefined : !janus} good="No Janus flag recorded" bad="Possible Janus risk flagged" unknown="Janus risk not assessed" />
          <AssessRow ok={sha1Used === undefined ? undefined : !sha1Used} good="No SHA-1 in certificate signature" bad="SHA-1 used in certificate signature" unknown="Certificate algorithm not assessed" />
          <AssessRow ok={md5Used === undefined ? undefined : !md5Used} good="No MD5 in certificate signature" bad="MD5 used in certificate signature" unknown="MD5 signature check not assessed" />
          {keyAlgo === 'RSA' ? <AssessRow ok={keySize && keySize > 0 ? keySize >= 2048 : undefined} good="Recorded RSA key is at least 2048-bit" bad={`Recorded RSA key is ${keySize}-bit`} unknown="RSA key size not assessed" />
            : <p className="ws-muted">{keyAlgo ? `RSA size check does not apply to ${keyAlgo} keys.` : 'Key size not assessed'}</p>}
        </div>
      </section>
      <section className="ws-card ws-card--pad" aria-label="Certificate issue intelligence">
        <div className="ws-section__head"><h2>Issue Intelligence</h2><SoftTag>{cw.issues ? `${issues.length} saved` : 'Not recorded'}</SoftTag></div>
        <p className="ws-muted certificate-issue-note">Saved severities and guidance from the analysis. Attack scenarios describe possible conditions, not observed exploitation.</p>
        {issues.length ? issues.map((issue, i) => <CertIssueCard key={issue.id || i} iss={issue} />)
          : <p className="ws-muted">{cw.issues ? 'Saved assessment contains no certificate issues.' : 'No issue details retained in this scan.'}</p>}
      </section>
      {certFindings.length ? <section className="ws-card ws-card--pad" aria-label="Saved certificate findings"><h2>Certificate Findings</h2><ul className="certificate-findings">{certFindings.map((title, i) => <li key={i}>{title}</li>)}</ul></section> : null}
    </div>
  )
}

function CertIssueCard({ iss }: { iss: CertIssue }) {
  const row = (label: string, val: ReactNode) => val ? (
    <div className="ws-kv__row"><span className="ws-kv__k">{label}</span><span className="ws-kv__v">{val}</span></div>
  ) : null
  return (
    <details className="certificate-issue">
      <summary><span className="ws-permhead">
        {iss.severity ? <SeverityTag severity={iss.severity} compact /> : <SoftTag>Severity not recorded</SoftTag>}
        <b>{iss.title || 'Certificate observation'}</b>
        {iss.masvs ? <SoftTag>{iss.masvs}</SoftTag> : null}
        {iss.owasp ? <SoftTag title="OWASP Mobile Top 10">{String(iss.owasp).split(':')[0]}</SoftTag> : null}
        <ChevronRight size={16} className="certificate-issue-chevron" />
      </span></summary>
      <div className="certificate-issue-body">
        {iss.attack_scenario ? <div className="certificate-scenario"><span className="ws-block__label">Potential attack scenario</span><p>{iss.attack_scenario}</p></div> : null}
        {(iss.prerequisites || []).length ? <div className="certificate-prerequisites"><div className="ws-block__label">Prerequisites</div><ul>{iss.prerequisites!.map((p, j) => <li key={j}>{p}</li>)}</ul></div> : null}
        <div className="ws-kv">
          {row('Affected versions', iss.affected_versions)}
          {row('Business impact', iss.business_impact)}
          {row('Technical impact', iss.technical_impact)}
          {row('OWASP', iss.owasp)}
          {row('MASVS', iss.masvs)}
          {row('Remediation', iss.remediation)}
          {row('Developer fix', iss.developer_fix)}
        </div>
      </div>
    </details>
  )
}

function AssessRow({ ok, good, bad, unknown = 'Not assessed' }: { ok?: boolean | null; good?: string; bad?: string; unknown?: string }) {
  if (typeof ok !== 'boolean') return <div className="ws-assess__row"><Minus size={15} /><span className="ws-muted">{unknown}</span></div>
  return (
    <div className="ws-assess__row">
      {ok ? <ShieldCheck size={15} style={{ color: '#067647' }} /> : <ShieldAlert size={15} style={{ color: SEV_COLOR.high }} />}
      <span style={{ color: ok ? 'var(--ws-ink-2)' : 'var(--sev-high)' }}>{ok ? good : bad}</span>
    </div>
  )
}

// ───────────────────────────── Network ───────────────────────────────────
const NET_GROUPS = [
  { key: 'ssl_bypass', label: 'SSL Bypass', rx: /ssl|trustmanager|hostnameverifier|trust all|x509/i },
  { key: 'webview_ssl', label: 'WebView SSL', rx: /webview.*ssl|onreceivedsslerror|proceed\(/i },
  { key: 'cleartext', label: 'Cleartext Traffic', rx: /cleartext|http:\/\/|usescleartext/i },
  { key: 'pinning', label: 'Certificate Pinning', rx: /pinning|certificatepinner|pin-set/i },
]

function urlScheme(u: string) {
  const m = /^([a-z][a-z0-9+.-]*):\/\//i.exec(String(u))
  return m ? m[1].toLowerCase() : ''
}
export function NetworkPanel({ results, onOpenCode, onOpenFinding }: AnalysisProps) {
  const nw = results.network_workspace || {}            // Phase 11.75 structure (preferred)
  const nc = results.network_config || {}
  const sum = nc.summary || {}
  const endpoints = nw.endpoints || results.endpoints || []
  const ipsRaw = nw.ips || results.ips || []
  const ips: NonNullable<ScanResults['ips']> = ipsRaw.map(ip => (ip && typeof ip === 'object') ? ip : { ip })
  const findings = results.findings || []
  const cloudConfig = results.cloud_config || []   // Phase 2.5.5 — Firebase/GCS buckets + endpoints
  const networkFindings = findings.flatMap(finding => {
    const groups = NET_GROUPS.filter(group => group.rx.test(`${finding.title} ${finding.category}`))
    return groups.length ? [{ finding, groups }] : []
  })
  const primary = new Set([...(nw.urls || []), ...(nw.websockets || []), ...endpoints])
  const byUrl = new Map<string, NonNullable<ScanResults['endpoints_intel']>>()
  for (const row of results.endpoints_intel || []) {
    const url = row.url || ''
    if (!byUrl.has(url)) byUrl.set(url, [])
    byUrl.get(url)!.push(row)
  }
  const allUrls = [...new Set([...primary, ...byUrl.keys()])]
  const suppressedIpCount = ips.filter(ip => ip.suppressed).length
  const hosts = [...new Set([...allUrls.map(networkHost), ...(nw.domains || []).map(domain => domain.toLowerCase().replace(/\.$/, ''))].filter(Boolean))]
  const ta = nw.trust_anchors || {}
  const configAssessed = nc.present === true && !nc.parse_error && !nc.unresolved_resource && !['error', 'not_assessed'].includes(nc.assessment_status!)
  const pinnedDomains = configAssessed && nc.domain_configs
    ? [...new Set(nc.domain_configs.flatMap(config =>
      config?.pin_set?.expired === false && config.pin_set.pins?.length ? config.domains || [] : [],
    ))]
    : nw.pinned_domains || sum.pinned_domains || []
  const nscPresent = nc.declared === false ? false : configAssessed ? true : null
  const cleartext = sum.cleartext_global ?? results.android_posture?.cleartextTraffic?.value
  const pinning = configAssessed ? sum.has_pinning : null

  const [protocol, setProtocol] = useState('')
  const [evidence, setEvidence] = useState('')
  const schemes = ['http', 'https', 'ws', 'wss']
  const schemeOf = (url: string) => schemes.includes(urlScheme(url)) ? urlScheme(url) : 'other'
  const [q, setQ] = useState('')
  const [tab, setTab] = useState('endpoints')
  const [limit, setLimit] = useState(60)
  const [showSuppressedIps, setShowSuppressedIps] = useState(false)
  const ql = q.trim().toLowerCase()

  return (
    <div className="network-panel">
      <div className="ws-section__head"><h1>Network</h1></div>
      <div className="ws-two ws-section network-overview">
        <div className="ws-card ws-card--pad">
          <div className="ws-section__head"><h2>Transport Posture</h2>
            <SoftTag>Network Security Config · {nscPresent === true ? 'Present' : nscPresent === false ? 'Not declared' : 'Not assessed'}</SoftTag>
          </div>
          <div className="ws-assess">
            <AssessRow ok={typeof cleartext === 'boolean' ? !cleartext : null} good="Global/base cleartext traffic restricted" bad="Global/base cleartext traffic permitted" unknown="Cleartext policy not assessed" />
            <AssessRow ok={pinning} good="Pin-set recorded in network configuration" bad="No pin-set recorded in network configuration" unknown="Configuration pinning not assessed" />
            <AssessRow ok={configAssessed ? ta.system : null} good="System CAs trusted (standard)" bad="System CAs not trusted" unknown="System CA trust not assessed" />
            <AssessRow ok={configAssessed && typeof ta.user === 'boolean' ? !ta.user : null} good="User CAs not trusted" bad="User CAs trusted (MITM risk)" unknown="User CA trust not assessed" />
            {(ta.custom || []).length ? <div className="ws-mcontrol">Custom anchors: {ta.custom!.join(', ')}</div> : null}
          </div>
        </div>
        <div className="ws-card ws-card--pad">
          <h2>Pinned Domains</h2>
          {pinnedDomains.length
            ? pinnedDomains.map((d, i) => <div key={i} className="ws-mono ws-mcontrol"><ShieldCheck size={12} style={{ color: '#067647' }} /> {d}</div>)
            : <p className="ws-muted">No pinned-domain entries are recorded here. Code-based pinning and runtime enforcement have not been established.</p>}
        </div>
      </div>

      <div className="ws-section">
        <div className="ws-toolbar network-tabs">
          <Chips value={tab} onChange={v => { setTab(v); setLimit(60) }} options={[
            { id: 'endpoints', label: 'Endpoints', count: allUrls.length },
            { id: 'hosts', label: 'Hosts', count: hosts.length },
            { id: 'ips', label: suppressedIpCount ? `IPs (${suppressedIpCount} suppressed)` : 'IPs', count: ips.length },
            { id: 'cloud', label: 'Cloud Config', count: cloudConfig.length },
            { id: 'findings', label: 'Findings', count: networkFindings.length },
          ]} />
        </div>
        {tab !== 'hosts' && <div className="ws-toolbar network-tools">
          <input type="search" className="ws-input" aria-label="Search network records" placeholder="Search this view…" value={q} onChange={e => { setQ(e.target.value); setLimit(60) }} />
          {tab === 'endpoints' && <>
            <select className="ws-input" aria-label="Protocol" value={protocol} onChange={e => { setProtocol(e.target.value); setLimit(60) }}>
              <option value="">All protocols</option>
              {[...schemes, 'other'].map(s => <option key={s} value={s}>{s === 'other' ? 'Other' : s.toUpperCase()} ({allUrls.filter(url => schemeOf(url) === s).length})</option>)}
            </select>
            <select className="ws-input" aria-label="Endpoint evidence" value={evidence} onChange={e => { setEvidence(e.target.value); setLimit(60) }}>
              <option value="">All evidence</option>
              <option value="primary">Primary inventory ({primary.size})</option>
              <option value="called">Called</option>
              <option value="referenced">Referenced</option>
              <option value="library-owned">Library-owned</option>
            </select>
          </>}
        </div>}
        {tab === 'endpoints' ? (() => {
          const rows = allUrls.flatMap(url => {
            if (protocol && schemeOf(url) !== protocol) return []
            if (evidence === 'primary' && !primary.has(url)) return []
            const records = byUrl.get(url) || []
            const matches = records.filter(r => (!evidence || evidence === 'primary' || r.evidence === evidence) &&
              [url, r.file, r.owner_type, r.evidence].join(' ').toLowerCase().includes(ql))
            if (!matches.length && (records.length || (evidence && evidence !== 'primary') || !url.toLowerCase().includes(ql))) return []
            return [{ url, records: matches }]
          })
          return <>
            <p className="ws-muted network-caption">{rows.length} of {allUrls.length} endpoints · {primary.size} in the primary inventory. Static evidence does not confirm network traffic.</p>
            {!rows.length ? <EmptyState title="No endpoints" body={allUrls.length ? 'No endpoints match these filters.' : 'No endpoints were recorded.'} /> :
              <div className="ws-card">
                {rows.slice(0, limit).map(({ url, records }) => {
                  const scheme = urlScheme(url)
                  const cleartext = scheme === 'http' || scheme === 'ws'
                  const href = primary.has(url) ? safeExternal(url) : undefined
                  return <div className="network-endpoint" key={url}>
                    <div className="network-address">
                      <span className={cleartext ? 'ws-pill ws-pill--risk' : 'ws-tag ws-tag--soft'}>{scheme.toUpperCase() || 'Other'}</span>
                      {href ? <a href={href} target="_blank" rel="noopener noreferrer">{url} <ArrowUpRight size={13} /></a> : <span>{url || 'URL not recorded'}</span>}
                      {cleartext && <SoftTag>Cleartext</SoftTag>}
                      {!primary.has(url) && <SoftTag>Additional evidence</SoftTag>}
                    </div>
                    {records.length ? records.map((r, i) => <div className="network-proof" key={i}>
                      <strong>{r.evidence || 'Evidence not recorded'}</strong>
                      <span>Owner · {r.owner_type || 'Not recorded'}</span>
                      <SourceReference file={r.file} onOpenCode={onOpenCode} />
                    </div>) : <div className="network-proof">No source evidence recorded</div>}
                  </div>
                })}
                <Pager count={rows.length} limit={limit} setLimit={setLimit} />
              </div>}
          </>
        })() : null}

        {tab === 'hosts' ? <NetworkHosts hosts={hosts} urls={allUrls} results={results} query={q} onQuery={setQ} onOpenCode={onOpenCode} /> : null}

        {tab === 'ips' ? (() => {
          const rows = ips.filter(ip => !ql || [ip.ip, ip.owner, ip.file_path, ip.classification_label, ip.type, ip.geo, ip.country, ...(ip.intelligence || [])].join(' ').toLowerCase().includes(ql))
          if (!rows.length) return <EmptyState title="No IP addresses" body={ips.length ? 'No IP addresses match your search.' : 'No literal IP addresses were found in the package.'} />
          // Noise classes (loopback/link-local/multicast/reserved/broadcast/docs and
          // placeholders) are classified + kept but suppressed-by-default; the rest
          // (public/private + context-promoted) are shown. A toggle reveals the noise.
          const visible = rows.filter(ip => !ip.suppressed)
          const suppressed = rows.filter(ip => ip.suppressed)
          const shown = showSuppressedIps ? rows : visible
          const renderIp = (ip: NonNullable<ScanResults['ips']>[number], i: number) => (
            <div key={i} className="ws-file" style={{ flexWrap: 'wrap', alignItems: 'center', gap: 6 }}>
              <span className="ws-mono" style={ip.suppressed ? { opacity: 0.6 } : undefined}>{ip.ip}</span>
              <SoftTag title="Classification">{ip.classification_label || ip.type || 'IP'}</SoftTag>
              <span className="network-owner">Owner · <span>{ip.owner || 'Not recorded'}</span></span>
              {ip.suppressed && <SoftTag>Suppressed</SoftTag>}
              {typeof ip.confidence === 'number' ? <span className="ws-muted" style={{ fontSize: 12 }} title="Scanner confidence in this IP indicator, not exploit probability">Confidence {ip.confidence}%</span> : null}
              {ip.file_path ? onOpenCode ? <button type="button" className="ws-btn ws-btn--sm ws-mono" title={ip.file_path}
                onClick={() => onOpenCode!(ip.file_path, Number.isInteger(ip.line) && ip.line! > 0 ? [ip.line!] : [], { source: 'IP indicator', ...(ip.snippet ? { snippet: ip.snippet } : {}) })}>
                {String(ip.file_path).split('/').pop()}{ip.line ? `:${ip.line}` : ''}</button>
                : <span className="ws-muted ws-mono" style={{ fontSize: 12 }} title={ip.file_path}>{String(ip.file_path).split('/').pop()}{ip.line ? `:${ip.line}` : ''}</span> : null}
              {ip.occurrences! > 1 ? <span className="ws-muted" style={{ fontSize: 12 }} title="Occurrences">×{ip.occurrences}</span> : null}
              {(ip.intelligence || []).map((t, j) => <SoftTag key={j} title="Intelligence">{t}</SoftTag>)}
              {ip.geo || ip.country ? <span className="ws-muted" style={{ fontSize: 12 }}>{ip.geo || ip.country}</span> : null}
            </div>
          )
          return (
            <div className="ws-card" style={{ overflow: 'hidden' }}>
              {!shown.length ? <EmptyState title="All matching IP indicators are suppressed" body="Reveal suppressed indicators to review their classification and source evidence." /> : null}
              {shown.slice(0, limit).map(renderIp)}
              <Pager count={shown.length} limit={limit} setLimit={setLimit} />
              {suppressed.length && !showSuppressedIps ? (
                <button type="button" className="ws-btn ws-btn--sm" style={{ margin: 10 }}
                  onClick={() => setShowSuppressedIps(true)}>
                  Show {suppressed.length} suppressed {suppressed.length === 1 ? 'indicator' : 'indicators'}
                </button>
              ) : null}
              {showSuppressedIps ? (
                <button type="button" className="ws-btn ws-btn--sm" style={{ margin: 10 }}
                  onClick={() => setShowSuppressedIps(false)}>Hide suppressed indicators</button>
              ) : null}
            </div>
          )
        })() : null}

        {tab === 'cloud' ? (() => {
          const rows = cloudConfig.filter(c => !ql ||
            [c.value, c.label, c.provider, c.project_id, c.owner_type, c.file_path].join(' ').toLowerCase().includes(ql))
          if (!rows.length) return <EmptyState title="No cloud configuration" body={cloudConfig.length ? 'No cloud config matches your search.' : 'No Firebase / Google Cloud storage buckets or endpoints were found.'} />
          return (
            <div className="ws-card" style={{ overflow: 'hidden' }}>
              {rows.slice(0, limit).map((c, i) => (
                <div key={i} className="ws-file" style={{ flexWrap: 'wrap', alignItems: 'center', gap: 6 }}>
                  <span className={`ws-pill ws-pill--${c.severity === 'low' ? 'risk' : 'ok'}`}>{c.provider}</span>
                  <SoftTag title="Cloud configuration type">{c.label}</SoftTag>
                  <span className="ws-file__path ws-mono" title={c.value}>{c.value}</span>
                  {c.project_id ? <SoftTag title="Project identifier">project: {c.project_id}</SoftTag> : null}
                  <span className="network-owner">Owner · {c.owner_type || 'Not recorded'}</span>
                  {c.file_path && <SourceReference file={c.file_path} line={c.line} onOpenCode={onOpenCode} />}
                  {c.occurrences! > 1 ? <span className="ws-muted" style={{ fontSize: 12 }} title="Occurrences">×{c.occurrences}</span> : null}
                </div>
              ))}
              <Pager count={rows.length} limit={limit} setLimit={setLimit} />
            </div>
          )
        })() : null}
        {tab === 'findings' && (() => {
          const rows = networkFindings.filter(({ finding, groups }) =>
            [finding.title, finding.category, finding.severity, ...groups.map(g => g.label)].join(' ').toLowerCase().includes(ql))
          return rows.length ? <div className="ws-card">
            {rows.slice(0, limit).map(({ finding, groups }, i) => <div className="network-finding" key={i}>
              <SeverityTag severity={finding.severity} compact />
              {onOpenFinding ? <button type="button" onClick={() => onOpenFinding(finding)}>{finding.title}</button> : finding.title}
              {groups.map(g => <SoftTag key={g.key}>{g.label}</SoftTag>)}
            </div>)}
            <Pager count={rows.length} limit={limit} setLimit={setLimit} />
          </div> : <p className="ws-muted">{networkFindings.length ? 'No findings match your search.' : 'No network-class findings were raised for this package.'}</p>
        })()}
      </div>
    </div>
  )
}

// ───────────────────────────────── Strings ─────────────────────────────────
// Both platforms. EVERY value here has already passed the backend's secret-redaction gate
// (strings_section.redact -> secret_intel.mask_value), so a credential in the string table is
// shown MASKED, never raw — a Strings section that printed an API key would be a leak, not a
// feature. Masked values are badged so the analyst knows why they are seeing dots.
export function StringsPanel({ results, onOpenCode }: AnalysisProps) {
  const s = results.strings || {}
  const cats = s.categories || []
  const [pages, setPages] = useState<Record<string, number>>({})
  const [q, setQ] = useState('')
  const ql = q.trim().toLowerCase()

  if (!cats.length && !(s.urls || []).length && !(s.emails || []).length && !(s.ips || []).length) {
    return <EmptyState title="No strings extracted" body="No categorized strings were found in this app." />
  }
  const match = (v: unknown) => !ql || String(v).toLowerCase().includes(ql)

  return (
    <section className="strings-panel investigation-panel">
      <header className="investigation-header"><div><span className="investigation-eyebrow">Extracted intelligence</span><h1>Strings</h1><p>Browse categorized values and expand their source references for closer inspection.</p></div><span className="investigation-header-icon"><FileText size={25} /></span></header>

      <div className="ws-metrics ws-section investigation-metrics">
        <Metric label="Categories" value={s.category_count ?? cats.length} />
        <Metric label="Matches" value={s.total_matches ?? 0} />
        <Metric label="Retained rows" value={cats.reduce((n,c) => n + (c.matches || []).length, 0)} />
        <Metric label="Emails" value={(s.emails || []).length} sub={`${s.emails_rejected ?? 0} FPs dropped`} />
      </div>

      <div className="ws-card investigation-toolbar"><div><h2>String inventory</h2><p>Categories keep related values together. Source lists expand on demand.</p></div><label className="investigation-search"><Search size={16} /><input className="ws-input" aria-label="Search extracted strings" placeholder="Filter strings…" value={q} onChange={e => {setQ(e.target.value); setPages({})}} /></label></div>
      {ql && !cats.some(c => (c.matches || []).some(m => match(m.value) || (m.files || []).some(match))) && ![...(s.emails || []), ...(s.urls || []), ...(s.ips || [])].some(match) ? <EmptyState title="No matching strings" body="Try a different value or source path." /> : null}

      {((s.emails || []).length || s.emails_rejected) && (!ql || (s.emails || []).some(match)) ? (
        <details className="ws-card ws-section strings-extra" open={ql ? true : undefined}>
          <summary><h2>Emails</h2><span>{(s.emails || []).length} retained</span><ChevronDown size={16} /></summary><div className="strings-category-body">
          {(s.emails || []).length ? (
            <div className="ws-scroll">
              {(s.emails || []).filter(match).map((e, i) => <div key={i} className="ws-mcontrol ws-mono">{e}</div>)}
            </div>
          ) : <p className="ws-muted" style={{ fontSize: 12.5 }}>No real addresses found.</p>}
          {s.emails_rejected ? (
            <p className="ws-muted" style={{ fontSize: 12, marginTop: 8 }}>
              {s.emails_rejected} false positive{s.emails_rejected === 1 ? '' : 's'} dropped
              (Dart runtime symbols, format-string hosts, library-internal addresses)
              {(s.emails_rejected_sample || []).length ? <> — e.g. <code className="ws-mono">{s.emails_rejected_sample![0]}</code></> : null}
            </p>
          ) : null}
        </div></details>
      ) : null}

      {cats.map(c => {
        const rows = (c.matches || []).filter(m => match(m.value) || (m.files || []).some(match))
        const page = Math.min(pages[c.name!] || 1, Math.max(1, Math.ceil(rows.length / 20)))
        if (!rows.length) return null
        return (
          <details key={`${c.name}:${ql}`} className="ws-card ws-section ws-string-category strings-category" open={ql ? true : undefined}>
            <summary><span className="strings-category-icon"><FileText size={17} /></span><h2>{c.name}</h2><span className="strings-category-count">{rows.length} retained{c.count! > (c.matches || []).length ? ` / ${c.count} matches` : ''}</span><ChevronDown size={16} /></summary>
            <div className="strings-category-body">
            {c.count! > (c.matches || []).length ? <p className="ws-muted">This older scan retained {(c.matches || []).length} of {c.count} values. Rescan to retain all values.</p> : null}
            {c.description ? <p className="ws-muted ws-string-category__description">{c.description}</p> : null}
            <div>
              {rows.slice((page - 1) * 20, page * 20).map((m, j) => (
                <div key={`${page}:${j}`} className="ws-string-match">
                  <div className="ws-string-match__head">
                  {m.masked ? <span className="ws-badge" title="Masked: this string is a credential">masked</span> : null}
                  <code className="ws-mono ws-string-match__value">{m.value}</code>
                  </div>
                  {(m.files || []).length ? <details className="strings-sources"><summary><FileCode2 size={13} />{m.files!.length} source reference{m.files!.length === 1 ? '' : 's'}<ChevronDown size={12} /></summary><div className="ws-string-files">{m.files!.map((file, index) => <button type="button" key={`${file}:${index}`} className="ws-btn ws-btn--sm ws-mono ws-string-file" onClick={() => onOpenCode?.(file)}>{file}<ArrowUpRight size={12} /></button>)}</div></details> : <span className="strings-no-source">No source reference retained</span>}
                </div>
              ))}
            </div>
            {rows.length > 20 ? <nav className="ws-string-pagination" aria-label={`${c.name} pages`}>
              {Array.from({length: Math.ceil(rows.length / 20)}, (_, n) => <button type="button" key={n} className="ws-btn ws-btn--sm" aria-label={`Page ${n + 1}`} aria-current={page === n + 1 ? 'page' : undefined} onClick={() => setPages({...pages,[c.name!]:n + 1})}>{n + 1}</button>)}
            </nav> : null}
            </div>
          </details>
        )
      })}

      {(s.urls || []).length && (!ql || s.urls!.some(match)) ? (
        <details className="ws-card ws-section strings-extra" open={ql ? true : undefined}>
          <summary><h2>URLs</h2><span>{(s.urls || []).length} retained</span><ChevronDown size={16} /></summary><div className="strings-category-body">
          <div className="ws-scroll" style={{ maxHeight: 300, overflowY: 'auto' }}>
            {(s.urls || []).filter(match).map((u, i) => <div key={i} className="ws-mono" style={{ fontSize: 12.5, padding: '3px 0', wordBreak: 'break-all' }}>{u}</div>)}
          </div>
        </div></details>
      ) : null}

      {(s.ips || []).length && (!ql || s.ips!.some(match)) ? (
        <details className="ws-card ws-section strings-extra" open={ql ? true : undefined}>
          <summary><h2>IP Addresses</h2><span>{(s.ips || []).length} retained</span><ChevronDown size={16} /></summary><div className="strings-category-body">
          {(s.ips || []).filter(match).map(ip => {
            const record = (s.ip_evidence || results.ips || []).find(row => row.ip === ip) || {}
            const evidence = record.file_evidence?.length ? record.file_evidence : record.file_path ? [{path:record.file_path,lines:record.line ? [record.line] : [],snippet:record.snippet}] : []
            return <div key={ip} style={{padding:'12px 0',borderBottom:'1px solid var(--ws-line)'}}>
              <div style={{display:'flex',gap:10,alignItems:'center'}}><b className="ws-mono">{ip}</b>{record.classification_label || record.type ? <SoftTag>{record.classification_label || record.type}</SoftTag> : null}</div>
              {evidence.map((ev,index) => <div key={`${ev.path}:${index}`} style={{marginTop:8}}>
                <button type="button" className="ws-btn ws-btn--sm ws-mono" onClick={() => onOpenCode?.(ev.path,ev.lines || [],{snippet:ev.snippet,source:'IP address',highlightLine:ev.lines?.[0]})}>View source · {ev.path}{ev.lines?.length ? `:${ev.lines[0]}` : ''}</button>
                {ev.snippet ? <pre className="ws-code" style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere',marginTop:8}}>{ev.snippet}</pre> : null}
              </div>)}
              {!evidence.length ? <p className="ws-muted">Source location was not retained in this scan.</p> : null}
            </div>
          })}
        </div></details>
      ) : null}
    </section>
  )
}

export function ManifestPanel({ results, onOpenCode }: AnalysisProps) {
  const info = results.app_info || {}
  const ms = results.manifest_security || {}
  const nc = results.network_config || {}
  const surface = results.attack_surface || {}
  const xml = results.manifest_xml
  const document = xml ? new DOMParser().parseFromString(xml, 'application/xml') : null
  const manifest = document?.documentElement.localName === 'manifest' && !document.getElementsByTagName('parsererror').length ? document.documentElement : null
  const app = Array.from(manifest?.children || []).find(element => element.localName === 'application') || null
  const sdk = Array.from(manifest?.children || []).find(element => element.localName === 'uses-sdk') || null
  const minSdk = recordedValue(manifestAttribute(sdk, 'minSdkVersion'), info.min_sdk, ms.min_sdk)
  const targetSdk = recordedValue(manifestAttribute(sdk, 'targetSdkVersion'), info.target_sdk, ms.target_sdk)
  const numericTarget = targetSdk != null && /^\d+$/.test(String(targetSdk)) && Number(targetSdk) > 0 ? Number(targetSdk) : undefined
  const cleartextDefault = numericTarget === undefined ? undefined : numericTarget < 28
  const flag = (name: string, saved: unknown, fallback?: boolean) => {
    const raw = manifestAttribute(app, name)
    const reported = flagValue(saved)
    if (app) {
      const value = raw === null ? fallback : flagValue(raw)
      return { value, note: raw !== null ? 'Manifest declaration' : fallback === undefined ? 'Attribute absent · default not assessed' : 'Platform default · attribute absent',
        raw: raw !== null && value === undefined ? raw : undefined,
        reported: reported !== value ? reported : undefined }
    }
    return { value: reported, note: reported === undefined ? 'Not recorded' : 'Saved analysis', raw: reported === undefined && typeof saved === 'string' ? saved : undefined }
  }
  const configReference = app ? manifestAttribute(app, 'networkSecurityConfig') : recordedValue(info.network_security_config_resource, nc.resource)
  const configDeclared = app ? configReference !== null : configReference ? true : flagValue(nc.declared)
  const configUnavailable = nc.unresolved_resource || nc.parse_error || (configDeclared === true && ['error', 'not_assessed'].includes(nc.assessment_status!))
  const groups: Record<string, NonNullable<NonNullable<ScanResults['permissions']>['classified']>> = { dangerous: [], signature: [], normal: [], unclassified: [] }
  const inventory = results.permissions
  const perms = [...(inventory?.classified || [])]
  for (const permission of inventory?.dangerous || []) {
    if (!permission.permission || !perms.some(p => p.permission === permission.permission)) perms.push({ ...permission, status: permission.status || 'dangerous' })
  }
  for (const permission of inventory?.all || []) {
    if (!perms.some(p => p.permission === permission)) perms.push({ permission })
  }
  for (const permission of perms) {
    const tier = ['dangerous', 'signature', 'normal'].includes(permission.status!) ? permission.status! : 'unclassified'
    groups[tier].push(permission)
  }
  const permissionsRecorded = [inventory?.classified, inventory?.all, inventory?.dangerous].some(Array.isArray)

  return (
    <div className="manifest-panel investigation-panel">
      <header className="investigation-header"><div><span className="investigation-eyebrow">Retained manifest data</span><h1>Manifest</h1><p>Application declarations, saved component inventory and permission classifications.</p></div>
        {xml && onOpenCode ? <button type="button" className="ws-btn" onClick={() => onOpenCode('AndroidManifest.xml', [], { source: 'Saved manifest' })}><FileCode2 size={15} />View manifest source</button> : null}
      </header>
      {xml && !manifest ? <p className="ws-callout">Saved manifest XML could not be parsed. Available structured fields are shown; absent attributes and defaults cannot be established.</p> : null}
      <div className="investigation-metrics manifest-metrics">
        <Metric label="Min SDK" value={minSdk ?? 'Not recorded'} />
        <Metric label="Target SDK" value={targetSdk ?? 'Not recorded'} />
        <Metric label="Version" value={recordedValue(manifestAttribute(manifest, 'versionName'), info.version_name, info.version) ?? 'Not recorded'} />
        <Metric label="Version code" value={recordedValue(manifestAttribute(manifest, 'versionCode'), info.version_code) ?? 'Not recorded'} />
        {(['activities', 'services', 'receivers', 'providers'] as const).map(type => {
          const components = surface[type]
          const unknown = components?.filter(component => flagValue(component.exported) === undefined).length || 0
          return <Metric key={type} label={`Exported ${type}`} value={components ? components.filter(component => flagValue(component.exported) === true).length : 'Not recorded'}
            sub={components ? `${components.length} retained${unknown ? ` · ${unknown} export status unknown` : ''}` : 'Component inventory unavailable'} />
        })}
      </div>
      <section className="ws-card ws-card--pad" aria-label="Manifest identity"><h2>Application</h2><Rows items={[
        ['Package', recordedValue(manifest?.getAttribute('package'), info.package) ?? 'Not recorded'], ['Main activity', recordedValue(info.main_activity) ?? 'Not recorded'],
      ]} /></section>
      <section className="ws-card ws-card--pad" aria-label="Manifest app flags">
        <h2>App Flags</h2>
        <div className="manifest-flags">
          <FlagRow label="debuggable" {...flag('debuggable', ms.debuggable ?? info.debuggable, false)} />
          <FlagRow label="allowBackup" {...flag('allowBackup', ms.allow_backup ?? ms.allowBackup ?? info.allow_backup ?? info.allowBackup, true)} />
          <FlagRow label="usesCleartextTraffic" {...flag('usesCleartextTraffic', ms.uses_cleartext_traffic ?? ms.usesCleartextTraffic ?? info.uses_cleartext_traffic ?? info.usesCleartextTraffic, cleartextDefault)} />
          <FlagRow label="networkSecurityConfig" value={configDeclared} note={app ? 'Manifest declaration' : configDeclared === undefined ? 'Declaration not recorded' : 'Saved analysis'} reported={flagValue(nc.declared) !== configDeclared ? flagValue(nc.declared) : undefined} raw={configReference == null ? undefined : String(configReference)} />
        </div>
        {configUnavailable ? <p className="ws-callout">Network configuration could not be resolved or parsed.</p> : null}
        {nc.file ? <p className="ws-muted">Saved configuration file: <code>{nc.file}</code></p> : null}
        <p className="ws-flag-hint ws-muted">These are manifest attributes, not runtime verification or the effective network policy. Platform defaults are shown only for confirmed absent attributes. Resource references remain unresolved here.</p>
      </section>
      <section aria-label="Manifest permission inventory"><h2>Permissions</h2>
        {!permissionsRecorded ? <p className="ws-callout">Permission inventory not recorded.</p> : <div className="manifest-permissions">
          {Object.entries(groups).map(([tier, permissions]) => {
            const recorded = Array.isArray(inventory?.classified) || Array.isArray(inventory?.all) || (tier === 'dangerous' && Array.isArray(inventory?.dangerous))
            return <section key={tier} className="ws-card ws-card--pad" aria-label={`${tier === 'unclassified' ? 'Unclassified' : tier[0].toUpperCase() + tier.slice(1)} permissions`}>
            <div className="ws-section__head"><h3>{tier === 'unclassified' ? 'Unclassified' : tier[0].toUpperCase() + tier.slice(1)}</h3><SoftTag>{recorded || permissions.length ? permissions.length : 'Not recorded'}</SoftTag></div>
            <div className="ws-scroll">{permissions.map((permission, i) => <div key={i} className="ws-mcontrol manifest-permission">
              <code>{permission.permission || permission.short_name || 'Unnamed permission'}</code>
              {permission.description ? <p className="ws-muted">{permission.description}</p> : null}
              {tier === 'unclassified' ? <span className="ws-muted">{permission.status ? `Saved classification: ${permission.status}` : 'Classification not recorded'}</span> : null}
            </div>)}{!permissions.length ? <p className="ws-muted">{recorded ? 'None recorded' : 'Classification inventory not recorded'}</p> : null}</div>
          </section>})}
        </div>}
      </section>
      {results.manifest_permissions?.length ? <section className="ws-card ws-card--pad" aria-label="Declared custom permissions"><h2>Declared Custom Permissions</h2>
        <p className="ws-muted">Permissions defined by this app; separate from the permissions it requests.</p>
        {results.manifest_permissions.map((permission, i) => <Rows key={i} items={[
          ['Name', permission.name || 'Not recorded'], ['Protection level', permission.raw_protection_level || permission.protection_level || 'Not recorded'],
        ]} />)}
      </section> : null}
      {info.manifest_metadata?.length ? <section className="ws-card ws-card--pad" aria-label="Saved application metadata"><h2>Application Metadata</h2>
        {info.manifest_metadata.map((entry, i) => <Rows key={i} items={[[entry.name || `Entry ${i + 1}`, entry.value === '' ? '(empty)' : entry.value ?? 'Not recorded']]} />)}
      </section> : null}
    </div>
  )
}

function manifestAttribute(element: Element | null, name: string) {
  return element?.getAttributeNS('http://schemas.android.com/apk/res/android', name) ?? element?.getAttribute(name) ?? null
}

function recordedValue(...values: (string | number | null | undefined)[]) {
  return values.find(value => value != null && String(value).trim() !== '' && value !== '?')
}

// Decode retained values only; an unresolved or absent value is never false.
function flagValue(value: unknown): boolean | undefined {
  if (typeof value === 'boolean') return value
  if (value && typeof value === 'object') return flagValue('state' in value ? value.state : undefined) ?? flagValue('value' in value ? value.value : undefined)
  const text = String(value ?? '').trim().toLowerCase()
  if (text === 'true' || text === '1') return true
  if (text === 'false' || text === '0') return false
  return undefined
}

function FlagRow({ label, value, note, raw, reported }: { label: string; value?: boolean; note: string; raw?: string; reported?: boolean }) {
  const text = value === undefined ? 'Not assessed' : label === 'networkSecurityConfig' ? value ? 'Declared' : 'Not declared' : value ? 'TRUE' : 'FALSE'
  return <div className="manifest-flag" role="group" aria-label={label}>
    <code>{label}</code><span className="ws-tag">{text}</span><span className="ws-flag-note">{note}</span>
    {raw ? <code className="manifest-flag-reference">{raw}</code> : null}
    {reported !== undefined ? <span className="manifest-flag-reference">Saved analysis reports: {reported ? 'TRUE' : 'FALSE'} · differs from the declaration shown above</span> : null}
  </div>
}

// ───────────────────────────── Components ────────────────────────────────
const COMP_TYPES = [
  { id: 'activities', label: 'Activities' }, { id: 'services', label: 'Services' },
  { id: 'receivers', label: 'Receivers' }, { id: 'providers', label: 'Providers' },
]
function compActions(c: ComponentEntry) { return c.actions || c.intent_actions || c.intent_filters || [] }
function compDeeplinks(c: ComponentEntry) {
  const savedLinks = [...(c.deep_links || []), ...(c.deeplinks || [])]
  const routes = savedLinks.map(link => {
    if (typeof link === 'string') return link.trim()
    if (!link?.scheme) return ''
    const port = link.host && link.port ? `:${link.port}` : ''
    return `${link.scheme}://${link.host || ''}${port}${link.path || ''}`
  })
  return [...new Set(routes.filter(Boolean))]
}
function compRisk(c: ComponentEntry, riskByName: Record<string, string | undefined>) {
  if (riskByName[c.name!]) return riskByName[c.name!]
  const unprotected = c.exported && !c.permission && (c.permission_protection || 'none') === 'none'
  if (c.exported && (c.deeplinks || []).length) return 'critical'
  if (c.exported && c.browsable) return 'high'
  if (unprotected) return 'high'
  if (c.exported) return 'medium'
  return 'low'
}

// ── Known CVEs in bundled libraries (CVE-MAP / OSV.dev) ───────────────────
// Reuses the data the backend already computes (results.components +
// source==='CVE-MAP' findings + results.cve_stats). No new API calls.
function cveLink(id?: string) {
  if (!id) return null
  return id.startsWith('CVE-')
    ? `https://nvd.nist.gov/vuln/detail/${id}`
    : `https://osv.dev/vulnerability/${id}`
}

function KnownCvesBlock({ results }: AnalysisProps) {
  const cveFindings = (results.findings || []).filter(f => f.source === 'CVE-MAP')
  const inventory = results.components || []
  const stats = results.cve_stats || {}

  // Nothing detected and nothing scanned → don't clutter the page.
  if (!cveFindings.length && !inventory.length) return null

  // Group CVE findings by their bundled component.
  const byComp: Record<string, Finding[]> = {}
  for (const f of cveFindings) {
    const c = (f.component || {}) as BundledComponent
    const key = c.product ? `${c.product}@${c.version}` : (f.snippet || f.title || 'unknown')
    ;(byComp[key] ||= []).push(f)
  }

  const vulnRows = Object.entries(byComp).map(([key, cves]) => {
    const c = (cves[0].component || {}) as BundledComponent
    const maxSev = cves.reduce((acc, f) => Math.min(acc, RISK_RANK[normSev(f.severity)] ?? 4), 4)
    return {
      key,
      product: c.product || key,
      version: c.version || '',
      ecosystem: c.ecosystem || '',
      binary: c.binary || '',
      cves: [...cves].sort((a, b) => (RISK_RANK[normSev(a.severity)] ?? 4) - (RISK_RANK[normSev(b.severity)] ?? 4)),
      maxSev,
    }
  }).sort((a, b) => a.maxSev - b.maxSev || b.cves.length - a.cves.length)

  const totalCves = cveFindings.length
  const kevCount = cveFindings.filter(f => f.kev).length
  const safeCount = inventory.filter(c => c.lookup_status === 'completed' && c.cve_count === 0).length
  const incomplete = inventory.filter(c => c.lookup_status !== 'completed')

  return (
    <div style={{ marginTop: 28 }}>
      <div className="ws-section__head">
        <h1>Known CVEs</h1>
        <span className="ws-muted">
          {inventory.length} bundled librar{inventory.length === 1 ? 'y' : 'ies'} · {totalCves} CVE{totalCves !== 1 ? 's' : ''}
          {kevCount ? ` · ${kevCount} KEV` : ''}
        </span>
      </div>

      {stats.kev_status ? <p className="ws-muted">KEV enrichment: {stats.kev_status}{stats.kev_error ? ` · ${stats.kev_error}` : ''}</p> : <p className="ws-muted">KEV execution status not recorded in this saved scan.</p>}
      {incomplete.length ? <details><summary>{incomplete.length} component lookup(s) incomplete or not recorded</summary>{incomplete.map((c, i) => <p key={i} className="ws-muted">{c.product} {c.version}: {c.lookup_error || 'Lookup status not recorded in this saved scan.'}</p>)}</details> : null}
      {vulnRows.length ? vulnRows.map(row => (
        <div key={row.key} className="ws-card ws-card--pad" style={{ marginBottom: 8 }}>
          <div className="ws-permhead">
            <SeverityTag severity={['critical', 'high', 'medium', 'low', 'info'][row.maxSev] || 'info'} compact />
            <span className="ws-mono" style={{ fontWeight: 560 }}>{row.product}{row.version ? ` ${row.version}` : ''}</span>
            {row.ecosystem ? <SoftTag>{row.ecosystem}</SoftTag> : null}
            {row.binary ? <span className="ws-muted ws-mono" style={{ fontSize: 12 }}>{row.binary}</span> : null}
            <span className="ws-pill ws-pill--risk" style={{ marginLeft: 'auto', textTransform: 'none' }}>{row.cves.length} CVE{row.cves.length !== 1 ? 's' : ''}</span>
          </div>
          <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 8 }}>
            {row.cves.map((f, i) => {
              const id = f.cve || f.rule_id
              const href = cveLink(f.cve)
              return (
                <div key={i} style={{ borderTop: i ? '1px solid var(--ws-line)' : 'none', paddingTop: i ? 8 : 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <SeverityTag severity={f.severity} compact />
                    <code className="ws-mono" style={{ fontWeight: 600 }}>{id}</code>
                    {f.kev ? <span className="ws-pill ws-pill--risk" style={{ textTransform: 'none' }} title="CISA Known Exploited Vulnerability — actively exploited in the wild">KEV</span> : null}
                    {f.cvss != null ? <SoftTag>CVSS {f.cvss}</SoftTag> : null}
                    {f.fix_version ? <SoftTag>Fixed in {f.fix_version}</SoftTag> : null}
                    {href ? <a style={{ marginLeft: 'auto', fontSize: 12, color: 'var(--ws-focus)', textDecoration: 'none', fontWeight: 600 }} href={href} target="_blank" rel="noopener noreferrer">View on {f.cve && f.cve.startsWith('CVE-') ? 'NVD' : 'OSV'} ↗</a> : null}
                  </div>
                  {f.description ? <div className="ws-muted" style={{ fontSize: 12.5, marginTop: 4, whiteSpace: 'pre-wrap' }}>{f.description}</div> : null}
                </div>
              )
            })}
          </div>
        </div>
      )) : (
        <EmptyState title="No CVE findings recorded" body={inventory.length ? (incomplete.length ? 'Some lookups were incomplete or their execution status was not recorded. This is not a clean vulnerability assessment.' : 'Completed scoped lookups returned no advisories; version detection and advisory coverage remain limited.') : 'No supported versioned components were identified. Native files may still be present; no CVE coverage is established.'} />
      )}

      <div className="ws-muted" style={{ fontSize: 12, marginTop: 10 }}>
        {stats.binaries_scanned != null ? `${stats.binaries_scanned} binaries scanned · ` : ''}
        {inventory.length} versioned component{inventory.length !== 1 ? 's' : ''}
        {safeCount ? ` · ${safeCount} with no advisory matches from completed lookups` : ''} · data from OSV.dev (cached 24h).
      </div>
    </div>
  )
}

export function ComponentsPanel({ results, onOpenCode }: AnalysisProps) {
  const surface: Record<string, ComponentEntry[] | undefined> = results.attack_surface || {}
  const inv = results.exported_component_inventory || {}
  const riskByName: Record<string, string | undefined> = {}
  ;(inv.components || []).forEach(c => { if (c.name) riskByName[c.name!] = c.risk })
  const [type, setType] = useState('activities')
  const [q, setQ] = useState('')
  const [sort, setSort] = useState('risk')
  const [filter, setFilter] = useState('all')   // all | exported | unprotected
  const [limit, setLimit] = useState(50)
  const allComponents = COMP_TYPES.flatMap(t => surface[t.id] || [])

  const ql = q.trim().toLowerCase()
  let items = (surface[type] || []).map(c => ({ ...c, _risk: compRisk(c, riskByName) }))
  if (filter === 'exported') items = items.filter(c => c.exported === true)
  if (filter === 'unprotected') items = items.filter(c => c.exported === true && !c.permission && !c.read_permission && !c.write_permission)
  items = items.filter(c => !ql || `${c.name} ${compActions(c).join(' ')} ${(c.authorities || '')}`.toLowerCase().includes(ql))
  items = [...items].sort((a, b) => sort === 'name'
    ? (a.name || '').localeCompare(b.name || '')
    : (RISK_RANK[a._risk!] ?? 4) - (RISK_RANK[b._risk!] ?? 4))

  return (
    <section className="components-panel investigation-panel">
      <header className="investigation-header"><div><span className="investigation-eyebrow">Android attack surface</span><h1>Application Components</h1><p>Inspect entry points, declared permissions and intent filters with their manifest evidence.</p></div><span className="investigation-header-icon"><Boxes size={25} /></span></header>
      <div className="investigation-metrics">
        <Metric label="Declared components" value={inv.total ?? allComponents.length} sub="Activities, services, receivers & providers" />
        <Metric label="Exported" value={inv.exported_total ?? allComponents.filter(c => c.exported).length} sub="Declared external entry points" />
        <Metric label="Permission declared" value={allComponents.filter(c => c.permission).length} sub="Component-level permission" />
        <Metric label="Deep-link components" value={allComponents.filter(c => compDeeplinks(c).length).length} sub="Declared link routes" />
      </div>
      <div className="ws-card component-types">
        <Chips value={type} onChange={t => { setType(t); setLimit(50) }} options={COMP_TYPES.map(t => ({ ...t, count: (surface[t.id] || []).length }))} />
      </div>
      <div className="ws-card component-toolbar">
        <label className="investigation-search"><Search size={16} /><input className="ws-input" aria-label="Search application components" placeholder="Filter by name, action, authority…" value={q} onChange={e => { setQ(e.target.value); setLimit(50) }} /></label>
        <div className="component-filters" role="group" aria-label="Component exposure">
        <Chips value={filter} onChange={v => { setFilter(v); setLimit(50) }} options={[
          { id: 'all', label: 'All' }, { id: 'exported', label: 'Exported' }, { id: 'unprotected', label: 'No declared permission' },
        ]} />
        </div><div className="component-sort" role="group" aria-label="Component sort"><span className="ws-muted">Sort</span>
        <Chips value={sort} onChange={setSort} options={[{ id: 'risk', label: 'Risk' }, { id: 'name', label: 'Name' }]} />
        </div>
      </div>
      <div className="component-results-label"><h2>{COMP_TYPES.find(t => t.id === type)?.label}</h2><span>{items.length} matching component{items.length === 1 ? '' : 's'}</span></div>

      {items.length ? (
        <>
          {items.slice(0, limit).map((c, i) => {
            const actions = compActions(c)
            const deeplinks = compDeeplinks(c)
            const unprotected = c.exported === true && !c.permission && !c.read_permission && !c.write_permission
            return (
              <article key={i} className="ws-card component-entry">
                <div className="component-entry-heading"><span className="component-entry-icon"><Boxes size={19} /></span><div><h3 title={c.name}>{c.short_name || c.name}</h3><p className="ws-mono">{c.name}</p></div><SeverityTag severity={c._risk} compact /></div>
                <div className="component-entry-tags">
                  {c.exported === true ? <span className="ws-pill ws-pill--risk">exported</span> : c.exported === false ? <span className="ws-pill ws-pill--ok">private</span> : <SoftTag>export status not assessed</SoftTag>}
                  {c.browsable ? <span className="ws-pill ws-pill--warn">browsable</span> : null}
                  {unprotected ? <span className="ws-pill ws-pill--risk">no declared permission</span> : null}
                  {c.permission ? <SoftTag title={c.permission}>permission declared</SoftTag> : null}
                </div>
                {deeplinks.length ? <div className="component-deep-links">
                  <h4>Declared deep {deeplinks.length === 1 ? 'link' : 'links'}</h4>
                  <ul>{deeplinks.map(link => <li key={link}><code>{link}</code></li>)}</ul>
                </div> : null}
                <details className="component-evidence"><summary><FileCode2 size={14} />Configuration and source evidence<ChevronDown size={14} /></summary>
                  <Rows items={[["Exported",String(c.exported)], ["Required permission",c.permission || 'None declared'],["Permission protection",c.permission_protection || 'Not assessed'],["Browsable",String(!!c.browsable)], ["Launcher",String(!!c.is_launcher)]]} />
                  {actions.length ? <p>All intent actions: {actions.join(', ')}</p> : null}
                  <button type="button" className="ws-btn ws-btn--sm" onClick={()=>onOpenCode?.('AndroidManifest.xml',[],{snippet:c.name,source:'component declaration'})}><FileCode2 size={14} />View manifest declaration<ArrowUpRight size={12} /></button>
                </details>
                {actions.length ? <div className="ws-muted" style={{ fontSize: 12, marginTop: 7 }}><b>Intent filters:</b> {actions.slice(0, 6).join(', ')}{actions.length > 6 ? ` +${actions.length - 6}` : ''}</div> : null}
                {c.authorities ? <div className="ws-muted" style={{ fontSize: 12, marginTop: 4 }}><b>Authorities:</b> {Array.isArray(c.authorities) ? c.authorities.join(', ') : c.authorities}</div> : null}
                {(c.read_permission || c.write_permission) ? <div className="ws-muted" style={{ fontSize: 12, marginTop: 4 }}>R/W perms: {c.read_permission || '—'} / {c.write_permission || '—'}</div> : null}
              </article>
            )
          })}
          <Pager count={items.length} limit={limit} setLimit={setLimit} />
        </>
      ) : <EmptyState title={`No ${type} match`} body={(surface[type] || []).length ? 'No components match the current search/filter.' : `This package declares no ${type}.`} />}

      <KnownCvesBlock results={results} />
      <DependencyEvidence results={results} onOpenCode={onOpenCode} />
    </section>
  )
}

// ───────────────────────────── Android APIs ──────────────────────────────
export function AndroidApiPanel({ results, onOpenCode }: AnalysisProps) {
  const api = results.android_api || {}
  const evidence = results.android_api_evidence || {}
  const entries = Object.entries(api).map(([cat, files]) => ({ cat, files: files || [], risk: apiRisk(cat) }))
  const [q, setQ] = useState('')
  const [riskFilter, setRiskFilter] = useState('all')
  const [open, setOpen] = useState<Record<string, boolean>>({})

  if (!entries.length) return <EmptyState title="No Android API usage classified" body="The analyzer did not categorize any platform API usage for this package (no decompiled sources matched the API signature set)." />

  // Evidence carries exact path+line+snippet per category for precise View Code.
  const evMap: Record<string, Record<string, NonNullable<NonNullable<ScanResults['android_api_evidence']>[string]>[number]>> = {}
  for (const [cat, list] of Object.entries(evidence)) {
    const m: typeof evMap[string] = {}
    for (const e of (list || [])) if (e && e.path && m[e.path] === undefined) m[e.path] = e
    evMap[cat] = m
  }

  const riskCounts = entries.reduce<Record<string, number>>((m, e) => { m[e.risk!] = (m[e.risk!] || 0) + 1; return m }, {})
  const ql = q.trim().toLowerCase()
  let rows = entries.filter(e => riskFilter === 'all' || e.risk === riskFilter)
  rows = rows.filter(e => !ql || e.cat.toLowerCase().includes(ql) || e.files.some(f => String(f).toLowerCase().includes(ql)))
  rows = [...rows].sort((a, b) => (RISK_RANK[a.risk] ?? 4) - (RISK_RANK[b.risk] ?? 4) || b.files.length - a.files.length)

  return (
    <div>
      <div className="ws-section__head"><h1>Android APIs</h1><span className="ws-muted">{entries.length} categories</span></div>
      <div className="ws-metrics ws-section">
        <Metric label="Categories" value={entries.length} />
        <Metric label="High risk" value={riskCounts.high || 0} />
        <Metric label="Medium risk" value={riskCounts.medium || 0} />
        <Metric label="Total references" value={entries.reduce((s, e) => s + e.files.length, 0)} />
      </div>
      <div className="ws-toolbar">
        <input className="ws-input" placeholder="Search categories or files…" value={q} onChange={e => setQ(e.target.value)} style={{ minWidth: 260 }} />
        <Chips value={riskFilter} onChange={setRiskFilter} options={[
          { id: 'all', label: 'All' },
          { id: 'high', label: 'High', count: riskCounts.high || 0 },
          { id: 'medium', label: 'Medium', count: riskCounts.medium || 0 },
          { id: 'low', label: 'Low', count: riskCounts.low || 0 },
        ]} />
      </div>

      {rows.length ? rows.map(({ cat, files, risk }) => {
        const isOpen = open[cat]
        const shown = isOpen ? files : files.slice(0, 6)
        return (
          <div key={cat} className="ws-card ws-card--pad" style={{ marginBottom: 10 }}>
            <div className="ws-permhead">
              <SeverityTag severity={risk} compact />
              <b style={{ fontSize: 14 }}>{cat}</b>
              <span className="ws-muted" style={{ fontSize: 12.5 }}>{files.length} reference{files.length !== 1 ? 's' : ''}</span>
            </div>
            <div className="ws-scroll" style={{ marginTop: 8 }}>
              {shown.map((file, i) => {
                const ev = (evMap[cat] || {})[file]
                return (
                  <div key={i} className="ws-file" onClick={() => onOpenCode!(file, ev && ev.line ? [ev.line] : [], ev ? { snippet: ev.snippet, source: 'android api', highlightLine: ev.line, approximate: !ev.line } : {})}>
                    <FileCode2 size={13} className="ws-muted" />
                    <span className="ws-file__path" title={file}>{file}{ev && ev.line ? `:${ev.line}` : ''}</span>
                    <ChevronRight size={13} className="ws-muted" />
                  </div>
                )
              })}
            </div>
            {files.length > 6 ? (
              <button type="button" className="ws-btn ws-btn--sm" style={{ marginTop: 8 }} onClick={() => setOpen(o => ({ ...o, [cat]: !o[cat] }))}>
                {isOpen ? 'Show fewer' : `Show all ${files.length}`}
              </button>
            ) : null}
          </div>
        )
      }) : <EmptyState title="No matching API categories" body="No categories match the current search/filter." />}
    </div>
  )
}

// ───────────────────────────── Malware / RE ──────────────────────────────
export function MalwarePanel({ results, onOpenCode }: AnalysisProps) {
  const hardening = results.hardening_assessment
  const apkid = results.apkid || {}
  const behavior = results.behavior_analysis || []
  const findings = results.findings || []
  const native = results.binaries || results.native_libs || []
  const trackers = results.trackers || []
  const vt = results.virustotal || {}
  const mp = (results.malware_perms || {}).malware_permissions || {}
  const suspiciousPerms = mp.matched || []
  const sdks = results.sdks || []
  const hasCtl = (rx: RegExp) => findings.some(f => rx.test(`${f.title} ${f.category}`) && !/not detected|not present|absent|missing|disabled/i.test(f.title || ''))
  const blob = JSON.stringify(apkid).toLowerCase()
  const [tq, setTq] = useState('')
  const [sq, setSq] = useState('')

  const indicators: [string, boolean][] = [
    ['Obfuscation', /obfuscat|proguard|r8|dexguard/.test(blob) || hasCtl(/obfuscat/i)],
    ['R8 / ProGuard', /proguard|r8/.test(blob)],
    ['Reflection', hasCtl(/reflection/i) || /reflect/.test(blob)],
    ['Dynamic Loading', hasCtl(/dynamic.*load|dexclassloader/i) || /dynamic/.test(blob)],
    ['Native Libraries', (native || []).length > 0],
    ['Root Detection', hasCtl(/root detection|rootbeer/i)],
    ['Emulator Detection', hasCtl(/emulator|qemu|genymotion/i) || /emulator/.test(blob)],
    ['Integrity / Attestation', hasCtl(/integrity|safetynet|play integrity|signature verif/i)],
    ['Anti-Debug / Anti-Analysis', /anti.?debug|anti.?vm|frida|xposed/.test(blob)],
  ]
  const obfCount = indicators.filter(([, p]) => p).length

  // Trackers vs bundled SDKs (RUN 35 R35-B). A bundled functional SDK (Maps, Sign-In, Payments)
  // is a real detection but NOT an Exodus-style tracker, so it must not inflate the tracker count.
  // Entries without kind retain the tracker default.
  const exodusTrackers = trackers.filter(t => t.kind !== 'sdk')
  const bundledSdks = trackers.filter(t => t.kind === 'sdk')
  const trackerRows = exodusTrackers.filter(t => !tq || `${t.name} ${t.category} ${t.pkg}`.toLowerCase().includes(tq.toLowerCase()))
  const trackerCats: Record<string, number> = {}
  exodusTrackers.forEach(t => { const c = t.category || 'Other'; trackerCats[c] = (trackerCats[c] || 0) + 1 })

  const avDetections = vt.main && ['clean', 'malicious', 'suspicious'].includes(vt.main.verdict || '') ? vt.main.malicious ?? null : null

  // SDKs (searchable).
  const sdkRows = sdks.filter(s => !sq || `${s.name} ${s.category} ${s.package}`.toLowerCase().includes(sq.toLowerCase()))

  return (
    <div>
      <div className="ws-section__head"><h1>App Protections &amp; Malware</h1></div>

      {/* Risk summary */}
      <div className="ws-metrics ws-section">
        <Metric label="Trackers" value={results.trackers == null ? 'Not recorded' : exodusTrackers.length} />
        <Metric label="SDKs" value={results.sdks == null ? 'Not recorded' : sdks.length} />
        <Metric label="Suspicious Perms" value={results.malware_perms?.malware_permissions ? `${suspiciousPerms.length}${mp.total ? ` / ${mp.total}` : ''}` : 'Not recorded'} />
        <Metric label="Static protection/packaging indicators" value={obfCount} />
        <Metric label="AV Detections" value={avDetections === null ? 'N/A' : avDetections} />
      </div>

      {/* Trackers */}
      <div className="ws-section">
        <div className="ws-section__head"><h2>Third-Party Trackers</h2><span className="ws-muted">{exodusTrackers.length}</span></div>
        {exodusTrackers.length ? (
          <>
            <div className="ws-toolbar"><input className="ws-input" placeholder="Search trackers…" value={tq} onChange={e => setTq(e.target.value)} style={{ minWidth: 240 }} />
              {Object.entries(trackerCats).map(([c, n]) => <SoftTag key={c}>{c} · {n}</SoftTag>)}</div>
            <div className="ws-card" style={{ overflow: 'hidden' }}>
              {trackerRows.map((t, i) => (
                <div key={i} className="ws-file">
                  <Bug size={13} style={{ color: SEV_COLOR.medium }} />
                  <span style={{ fontWeight: 560, fontSize: 13 }}>{t.name}</span>
                  {t.category ? <SoftTag>{t.category}</SoftTag> : null}
                  <Disclosure title="Tracker provenance">{() => <><MoreRows rows={t.evidence || []} render={(ev, j) => <p key={j}>{ev.type}: {ev.value}</p>} /><p>Class/package indicators do not establish runtime transmission.</p></>}</Disclosure>
                  {t.confidence ? <span className="ws-tag" style={{ color: t.confidence === 'confirmed' ? SEV_COLOR.low : SEV_COLOR.medium, borderColor: 'currentColor' }} title={t.domain_observed ? `Corroborated by endpoint: ${t.domain}` : 'Code-class match only'}>{t.confidence}</span> : null}
                  <span className="ws-file__path ws-mono ws-muted" title={t.matched_class || t.pkg}>{t.matched_class || t.pkg}</span>
                </div>
              ))}
              {!trackerRows.length ? <p className="ws-muted" style={{ padding: 14 }}>No trackers match your search.</p> : null}
            </div>
          </>
        ) : <EmptyState title={results.trackers == null ? "Tracker assessment not recorded" : "No trackers detected"} body="No tracker matches are retained here; this is not a runtime privacy verdict." />}

        {/* Bundled SDKs — detected the same way but functional, not Exodus trackers. */}
        {bundledSdks.length ? (
          <div style={{ marginTop: 12 }}>
            <div className="ws-section__head"><h3>Bundled SDKs (detected, not trackers)</h3><span className="ws-muted">{bundledSdks.length}</span></div>
            <p className="ws-muted" style={{ margin: '4px 0 8px' }}>Functional SDKs (maps, sign-in, payments) present in the app. These are functional SDK classifications, not runtime privacy findings, and are not counted as tracker signatures.</p>
            <div className="ws-card" style={{ overflow: 'hidden' }}>
              {bundledSdks.map((t, i) => (
                <div key={i} className="ws-file">
                  <span style={{ fontWeight: 560, fontSize: 13 }}>{t.name}</span>
                  {t.category ? <SoftTag>{t.category}</SoftTag> : null}
                  <span className="ws-file__path ws-mono ws-muted" title={t.matched_class || t.pkg}>{t.matched_class || t.pkg}</span>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </div>

      {/* SDKs */}
      <div className="ws-section">
        <div className="ws-section__head"><h2>Bundled SDKs</h2><span className="ws-muted">{sdks.length}</span></div>
        {sdks.length ? (
          <>
            <div className="ws-toolbar"><input className="ws-input" placeholder="Search SDKs…" value={sq} onChange={e => setSq(e.target.value)} style={{ minWidth: 240 }} /></div>
            <div className="ws-card" style={{ overflow: 'hidden' }}>
              {sdkRows.map((s, i) => (
                <div key={i} className="ws-file">
                  <Boxes size={13} className="ws-muted" />
                  <span style={{ fontWeight: 560, fontSize: 13 }}>{s.name}</span>
                  {s.category ? <SoftTag>{s.category}</SoftTag> : null}
                  {s.severity && s.severity !== 'info' ? <SeverityTag severity={s.severity} compact /> : null}
                  <span className="ws-file__path ws-mono ws-muted" title={s.package}>{s.package}</span>
                </div>
              ))}
              {!sdkRows.length ? <p className="ws-muted" style={{ padding: 14 }}>No SDKs match your search.</p> : null}
            </div>
          </>
        ) : <EmptyState title={results.sdks == null ? "SDK inventory not recorded" : "No SDKs identified"} body="No SDK signatures are retained here." />}
      </div>

      {/* AV detections */}
      <div className="ws-section">
        <h2>AV Detections (VirusTotal)</h2>
        <ReputationEvidence results={results} />
      </div>

      {/* Suspicious permissions */}
      <div className="ws-section">
        <div className="ws-section__head"><h2>Suspicious Permissions</h2><span className="ws-muted">{suspiciousPerms.length}</span></div>
        {suspiciousPerms.length ? (
          <div className="ws-card ws-card--pad">
            {suspiciousPerms.map((p, i) => <div key={i} className="ws-mcontrol"><ShieldAlert size={12} style={{ color: SEV_COLOR.medium }} /> <span className="ws-mono" style={{ fontSize: 12.5 }}>{p}</span></div>)}
            <p className="ws-muted" style={{ fontSize: 12, marginTop: 8 }}>Permissions frequently abused by malware ({suspiciousPerms.length} of {mp.total || '?'} known). Presence is not malicious on its own.</p>
          </div>
        ) : <EmptyState title={results.malware_perms?.malware_permissions ? "No watchlist permission matches" : "Permission overlap not recorded"} body="Permission overlap is a static watchlist assessment, not a malware verdict." />}
      </div>

      <Disclosure title="Common-abuse permission dataset">{() => <>
        <p className="ws-muted">Separate overlapping watchlist; permission presence is not a malware verdict.</p>
        <p>{results.malware_perms?.common_malware_permissions ? `${results.malware_perms.common_malware_permissions.count ?? 'Unknown'} matched / ${results.malware_perms.common_malware_permissions.total ?? 'Unknown'} watchlist entries` : 'Assessment not recorded.'}</p>
        <MoreRows rows={results.malware_perms?.common_malware_permissions?.matched || []} render={(permission, i) => <div key={i}>{permission} <SourceReference file={results.manifest_xml ? 'AndroidManifest.xml' : undefined} snippet={permission} onOpenCode={onOpenCode} /></div>} />
      </>}</Disclosure>
      <HardeningEvidence assessment={hardening} onOpenCode={onOpenCode} />
      <div className="ws-section">
        <h2>Obfuscation &amp; Protection Indicators</h2>
        <p className="ws-muted">These are pattern matches, not confirmation that a defense executes or works.</p>
        <div className="ws-masvs-grid">
          {indicators.map(([label, present]) => (
            <div key={label} className="ws-mcard" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              {present ? <Bug size={16} style={{ color: SEV_COLOR.medium }} /> : <ShieldCheck size={16} className="ws-muted" />}
              <div><div style={{ fontWeight: 600, fontSize: 13 }}>{label}</div><div className="ws-muted" style={{ fontSize: 12 }}>{present ? 'Recorded match' : results.apkid != null || results.findings != null ? 'No recorded match' : 'Not recorded'}</div></div>
            </div>
          ))}
        </div>
      </div>

      {Object.keys(apkid).length ? (
        <div className="ws-section">
          <h2>DEX String Indicators</h2>
          {Object.entries(apkid).map(([dex, cats]) => (
            <div key={dex} className="ws-card ws-card--pad" style={{ marginBottom: 8 }}>
              <div className="ws-mono" style={{ fontWeight: 560, marginBottom: 6 }}>{dex}</div>
              {Object.entries(cats || {}).map(([cat, vals]) => (
                <div key={cat} style={{ display: 'flex', gap: 8, padding: '3px 0', flexWrap: 'wrap' }}>
                  <span className="ws-muted" style={{ fontSize: 12.5, minWidth: 110 }}>{cat}</span>
                  {(vals || []).map(v => <SoftTag key={v}>{v}</SoftTag>)}
                </div>
              ))}
            </div>
          ))}
        </div>
      ) : null}

      {behavior.length ? (
        <div className="ws-section">
          <h2>Behavior Analysis</h2>
          <MoreRows rows={behavior} render={(b, i) => (
            <div key={i} style={{ display: 'flex', gap: 8, alignItems: 'center', padding: '6px 0', borderTop: i ? '1px solid var(--ws-line)' : 'none' }}>
              <div className="ws-behavior-content"><div className="ws-behavior-title"><SeverityTag severity={b.severity || 'info'} compact /><span>{b.title}</span></div>
              <Disclosure title="Behavior evidence and prerequisites">{() => <><p>{b.description}</p><Fields rows={[
                ['Owner scope', b.owner_scope || 'Not recorded'], ['Prerequisite met', b.prerequisite_met == null ? 'Not recorded' : String(b.prerequisite_met)], ['Source files', b.file_count], ['Application files', b.app_owned_file_count], ['Standards', [b.cwe, b.masvs, b.owasp].filter(Boolean).join(' · ')],
              ]} /><MoreRows rows={b.files || []} render={(file, j) => <div key={j}><SourceReference file={file} onOpenCode={onOpenCode} /></div>} /></>}</Disclosure></div>
            </div>
          )} />
        </div>
      ) : null}
    </div>
  )
}

// ───────────────────────────── Compare ───────────────────────────────────
export function ComparePanel({ results }: AnalysisProps) {
  const history = useMemo(() => loadLocalHistory().filter(h => h.scan_id && h.scan_id !== results.scan_id), [results.scan_id])
  const [otherId, setOtherId] = useState(history[0]?.scan_id || '')
  const other = useMemo(() => otherId ? getStoredScan(otherId) : null, [otherId])

  if (!history.length) return <EmptyState title="No other scans to compare" body="Scan another app (viewed in this browser) to enable side-by-side comparison." />

  const metric = (r: ScanResults | null): Record<string, string | number> => {
    if (!r) return {}
    const sev = r.severity_summary || {}
    return {
      score: r.score?.score ?? '—', trust: r.trust_score?.applicable === false ? 'N/A' : r.trust_score?.partial ? 'Partial' : r.trust_score?.score ?? '—',
      masvs: r.masvs_summary?.overall_score ?? '—',
      findings: (r.findings || []).length,
      crit: sev.critical ?? 0, high: sev.high ?? 0,
      secrets: r.secrets_summary?.total_application_secrets ?? (r.secrets || []).length,
      components: ['activities', 'services', 'receivers', 'providers'].reduce((s, t) => s + ((r.attack_surface as Record<string, ComponentEntry[]> || {})[t] || []).length, 0),
      perms: (r.permissions?.classified || r.permissions?.all || []).length,
      chains: (r.cloud_attack_paths || []).length + (r.findings || []).filter(f => f.is_attack_chain).length,
    }
  }
  const A = metric(results), B = metric(other)
  const ROWS = [['Security Score', 'score'], ['Trust Score', 'trust'], ['MASVS Coverage', 'masvs'], ['Findings', 'findings'], ['Critical', 'crit'], ['High', 'high'], ['Secrets', 'secrets'], ['Components', 'components'], ['Permissions', 'perms'], ['Attack Chains', 'chains']]

  return (
    <div>
      <div className="ws-section__head"><h1>Scan Compare</h1></div>
      <div className="ws-toolbar">
        <span className="ws-muted">Compare against:</span>
        <select className="ws-input" value={otherId} onChange={e => setOtherId(e.target.value)}>
          {history.map(h => <option key={h.scan_id} value={h.scan_id}>{h.app_name} · {(h.scan_id || '').slice(0, 8)}</option>)}
        </select>
      </div>
      {!other ? <EmptyState title="Snapshot unavailable" body="The selected scan's full results are not cached in this browser." /> : (
        <div className="ws-card" style={{ overflow: 'hidden' }}>
          <div className="ws-cmp ws-cmp--head"><div>Metric</div><div>{results.app_name}</div><div>{other.app_name}</div><div>Δ</div></div>
          {ROWS.map(([label, key]) => {
            const a = Number(A[key]), b = Number(B[key])
            const delta = Number.isFinite(a) && Number.isFinite(b) ? a - b : null
            return (
              <div key={key} className="ws-cmp">
                <div className="ws-muted">{label}</div><div><b>{A[key]}</b></div><div><b>{B[key]}</b></div>
                <div style={{ color: delta! > 0 ? 'var(--sev-high)' : delta! < 0 ? '#067647' : 'var(--ws-ink-3)' }}>{delta === null ? '—' : delta > 0 ? `+${delta}` : delta}</div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

// ───────────────────────────── AI Assistant ──────────────────────────────
// Phase 11.986: dispatches through the SAME backend path as the Finding drawer
// and Ask-AI chat (/api/ai/action via runFindingAction). The old runAssist seam
// was hardwired off (liveAiEnabled() === false), so this page always rendered
// offline deterministic templates even when DeepSeek was selected. It now lists
// the backend's real providers and reports the true provider/model/mode.
const ASSISTANT_ACTIONS = [
  { id: 'summary', label: 'Executive Summary', needs: 'results' },
  { id: 'explain', label: 'Explain Finding', needs: 'finding' },
  { id: 'verify', label: 'Verify Finding', needs: 'finding' },
  { id: 'worth_testing', label: 'Worth Testing?', needs: 'finding' },
  { id: 'generate_poc', label: 'Generate PoC', needs: 'finding' },
  { id: 'generate_fix', label: 'Generate Fix', needs: 'finding' },
]
const _ASSIST_META_KEYS = new Set(['provider', 'model', 'mode', 'cached', 'note', 'action', 'usage', 'latency_ms', 'confidence', 'limitations', 'summary', 'reasoning', 'answer'])

function AssistantResultFields({ result }: { result: Record<string, unknown> }) {
  // Generic, action-agnostic render of the structured envelope result so every
  // backend action shows meaningfully without per-action code.
  return (
    <>
      {Object.entries(result).map(([k, v]) => {
        if (_ASSIST_META_KEYS.has(k) || v == null || v === '' || (Array.isArray(v) && !v.length)) return null
        const label = k.replace(/_/g, ' ')
        if (Array.isArray(v)) {
          return <div key={k} className="ws-block"><div className="ws-block__label" style={{ textTransform: 'capitalize' }}>{label}</div><ul>{v.map((x, i) => <li key={i}>{typeof x === 'string' ? x : JSON.stringify(x)}</li>)}</ul></div>
        }
        if (typeof v === 'object') return null
        return <div key={k} className="ws-block"><div className="ws-block__label" style={{ textTransform: 'capitalize' }}>{label}</div><p style={{ whiteSpace: 'pre-wrap' }}>{String(v)}</p></div>
      })}
    </>
  )
}

export function AiAssistantPanel({ results }: AnalysisProps) {
  const [providers, setProviders] = useState<AiProvider[]>([])
  const [provider, setProvider] = useState('')
  const [action, setAction] = useState('summary')
  const [targetId, setTargetId] = useState('0')
  const [out, setOut] = useState<AiActionResult | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => { setTargetId('0') }, [results])
  const findings = results.findings || []
  const need = (ASSISTANT_ACTIONS.find(a => a.id === action) || {}).needs

  useEffect(() => { fetchAiProviders().then(d => setProviders(d.providers || [])) }, [])

  const run = async () => {
    setBusy(true)
    try {
      const finding = need === 'finding'
        ? findings[Number(targetId)]
        : undefined
      if (need === 'finding' && !finding) return
      const res = await runFindingAction({ action, provider: provider || undefined, finding, results })
      setOut({ ...res, action })
    } finally { setBusy(false) }
  }

  const meta = out || {}
  const providerFailed = out && meta.mode !== 'llm' && !!meta.note
  const r = meta.result || {}
  const headline = r.answer || r.summary || meta.summary || ''

  return (
    <div>
      <div className="ws-section__head"><h1>AI Actions</h1><SoftTag>provider-agnostic</SoftTag></div>
      <div className="ws-card ws-card--pad ws-section">
        <div className="ws-aiform">
          <label>Provider
            <select className="ws-input" value={provider} onChange={e => { setProvider(e.target.value); setOut(null) }} aria-label="AI provider">
              <option value="">Auto / Deterministic</option>
              {providers.map(p => <option key={p.id} value={p.id} disabled={!p.available}>{p.name}{p.available ? '' : ' (unavailable)'}</option>)}
            </select>
          </label>
          <label>Action
            <select className="ws-input" value={action} onChange={e => { setAction(e.target.value); setOut(null) }}>
              {ASSISTANT_ACTIONS.map(a => <option key={a.id} value={a.id}>{a.label}</option>)}
            </select>
          </label>
          {need === 'finding' ? (
            <label>Finding
              <select className="ws-input" value={targetId} onChange={e => setTargetId(e.target.value)}>
                {findings.slice(0, 100).map((f, i) => <option key={i} value={String(i)}>{f.title} · {f.file_path || f.id || `Occurrence ${i + 1}`}{f.line ? `:${f.line}` : ''}</option>)}
              </select>
            </label>
          ) : null}
        </div>
        <button type="button" className="ws-btn ws-btn--primary" style={{ marginTop: 12 }} onClick={run} disabled={busy}>
          <Sparkles size={14} /> {busy ? 'Generating…' : 'Run'}
        </button>
      </div>

      {out ? (
        <div className="ws-card ws-card--pad">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10, flexWrap: 'wrap' }}>
            <h2 style={{ margin: 0 }}>Result</h2>
            <span className="ws-tag ws-tag--soft"><Sparkles size={11} /> Provider: {meta.provider || 'deterministic'}</span>
            {meta.model ? <span className="ws-tag ws-tag--soft">Model: {meta.model}</span> : null}
            <span className="ws-tag ws-tag--soft">Mode: {meta.mode === 'llm' ? 'llm' : meta.mode === 'error' ? 'error' : 'deterministic'}</span>
            <span className="ws-tag ws-tag--soft">Cached: {meta.cached ? 'yes' : 'no'}</span>
            {meta.confidence ? <span className="ws-tag ws-tag--soft">conf: {meta.confidence}</span> : null}
          </div>
          {providerFailed ? (
            <div className="ws-callout ws-callout--fp" style={{ marginBottom: 10 }}>
              <b>Provider failed — showing deterministic answer.</b><br />{meta.note}
            </div>
          ) : null}
          {headline ? <p style={{ whiteSpace: 'pre-wrap', marginTop: 0 }}>{headline}</p> : null}
          <AssistantResultFields result={r} />
          {meta.reasoning || r.reasoning ? <div className="ws-block"><div className="ws-block__label">Reasoning</div><p style={{ whiteSpace: 'pre-wrap' }}>{meta.reasoning || r.reasoning}</p></div> : null}
          {meta.limitations || r.limitations ? <div className="ws-block"><div className="ws-block__label">Limitations</div><div className="ws-callout ws-callout--fp">{meta.limitations || r.limitations}</div></div> : null}
        </div>
      ) : (
        <p className="ws-muted">Pick a provider and action, then Run. With no LLM provider configured this returns Aegis Droid's deterministic, evidence-only analysis; select DeepSeek/Claude/OpenAI/Gemini (or Ollama) to dispatch to a model.</p>
      )}
    </div>
  )
}

// ───────────────────────────── Code Browser ──────────────────────────────
function flattenFiles(files: unknown): string[] {
  // Backend may return a nested tree (dict) or a flat list of paths.
  if (Array.isArray(files)) return files
  const out: string[] = []
  const walk = (node: unknown, prefix: string) => {
    if (Array.isArray(node)) { node.forEach(n => out.push(prefix ? `${prefix}/${n}` : n)); return }
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        if (v && typeof v === 'object') walk(v, prefix ? `${prefix}/${k}` : k)
        else out.push(prefix ? `${prefix}/${k}` : k)
      }
    }
  }
  walk(files, '')
  return out
}

export function CodeBrowserPanel({ results, scanId, onOpenCode }: AnalysisProps) {
  const [files, setFiles] = useState<string[] | null>(null)
  const [err, setErr] = useState('')
  const [q, setQ] = useState('')

  useEffect(() => {
    let cancelled = false
    apiFetch(`/api/scans/${scanId}/files`)
      .then(r => r.json())
      .then(d => { if (!cancelled) setFiles(flattenFiles(d.files || [])) })
      .catch(() => { if (!cancelled) setErr('File listing unavailable for this scan.') })
    return () => { cancelled = true }
  }, [scanId])

  // Fallback: derive from evidence paths when the listing endpoint is empty.
  const evidenceFiles = useMemo(() => {
    const s = new Set<string>()
    for (const f of results.findings || []) { const p = f.file_path || f.full_path; if (p) s.add(p) }
    return [...s]
  }, [results])

  const list = (files && files.length ? files : evidenceFiles)
  const filtered = q ? list.filter(p => p.toLowerCase().includes(q.toLowerCase())) : list

  return (
    <div>
      <div className="ws-section__head"><h1>Code Browser</h1><span className="ws-muted">{list.length} files</span></div>
      <div className="ws-toolbar"><input className="ws-input" placeholder="Search files…" value={q} onChange={e => setQ(e.target.value)} style={{ minWidth: 320 }} /></div>
      {err && !list.length ? <EmptyState title="Source unavailable" body={err} /> : null}
      <div className="ws-card" style={{ overflow: 'hidden' }}>
        {filtered.slice(0, 500).map((p, i) => (
          <div key={i} className="ws-file" onClick={() => onOpenCode!(p, [])}>
            <FileText size={13} className="ws-muted" />
            <span className="ws-file__path" title={p}>{p}</span>
            <ArrowUpRight size={12} className="ws-muted" />
          </div>
        ))}
        {!filtered.length ? <p className="ws-muted" style={{ padding: 16 }}>No files match.</p> : null}
      </div>
      <p className="ws-muted" style={{ marginTop: 10, fontSize: 12.5 }}>Open a file to search within it, jump between matches (Enter / Shift+Enter), and copy snippets. Evidence links from findings auto-scroll to the exact line.</p>
    </div>
  )
}

// ───────────────────────────── CISO Summary ──────────────────────────────
// Phase 11.95 Task 3 — business-level posture from results.ciso_summary
// (deterministic backend rollup; no fabricated content).
const RISK_RATING_COLOR: Record<string, string> = { Critical: '#7f1d1d', High: '#dc2626', Medium: '#ea8600', Low: '#3b82f6' }
const PRIORITY_COLOR: Record<string, string> = { P0: '#7f1d1d', P1: '#dc2626', P2: '#ea8600', P3: '#3b82f6' }

export function CisoSummaryPanel({ results, onOpenSection }: AnalysisProps) {
  const ciso = results.ciso_summary || {}
  const score = results.score || {}
  if (!ciso.overall_posture) {
    return <EmptyState title="CISO summary unavailable" body="This scan predates executive summary generation. Re-run the scan to populate it." />
  }
  const mat = ciso.security_maturity || {}
  const matLevel = mat.label === 'strong' ? 'strong' : mat.label === 'moderate' ? 'moderate' : 'weak'
  void matLevel
  const rrColor = RISK_RATING_COLOR[ciso.risk_rating!] || '#6b7280'

  return (
    <div>
      <div className="ws-section__head"><h1>CISO Summary</h1>
        <span className="ws-rating" style={{ background: rrColor, color: '#fff' }}>{ciso.risk_rating} risk</span></div>

      <div className="ws-metrics ws-section">
        <Metric label="Risk Rating" value={ciso.risk_rating || '—'} />
        <Metric label="Security Grade" value={<>{ciso.security_grade ?? score.grade ?? '—'}</>} sub={score.score != null ? `${score.score}/100` : ''} />
        <Metric label="Security Maturity" value={mat.label || '—'} sub={mat.score != null ? `${mat.score}/100 MASVS` : ''} />
        {ciso.trust_score != null ? <Metric label="Report Trust" value={`${ciso.trust_score}/100`} sub="evidence quality" /> : null}
      </div>

      <div className="ws-card ws-card--pad ws-section">
        <h2>Overall Posture</h2>
        <p style={{ fontSize: 14, lineHeight: 1.6 }}>{ciso.overall_posture}</p>
        {ciso.most_critical_issue ? (
          <div className="ws-callout" style={{ marginTop: 12, borderLeft: `3px solid ${rrColor}` }}>
            <b>Most Critical Issue:</b> {ciso.most_critical_issue}
          </div>
        ) : null}
      </div>

      <div className="ws-two ws-section">
        <div className="ws-card ws-card--pad">
          <h2>Business Risks</h2>
          {(ciso.business_risks || []).length ? (
            <div className="ws-list">
              {ciso.business_risks!.map((b, i) => (
                <div key={i} className="ws-list__row" style={{ alignItems: 'flex-start', flexDirection: 'column', gap: 3, borderTop: i ? '1px solid var(--ws-line)' : 'none' }}>
                  <b style={{ fontSize: 13.5 }}>{b.risk}</b>
                  <span className="ws-muted" style={{ fontSize: 12.5 }}>{b.detail}</span>
                </div>
              ))}
            </div>
          ) : <p className="ws-muted">No material business risks derived from the findings.</p>}
        </div>
        <div className="ws-card ws-card--pad">
          <h2>Attack Surface Concerns</h2>
          {(ciso.attack_surface_concerns || []).length ? (
            <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13, lineHeight: 1.6 }}>
              {ciso.attack_surface_concerns!.map((c, i) => <li key={i}>{c}</li>)}
            </ul>
          ) : <p className="ws-muted">No notable externally reachable exposure detected.</p>}
          {(mat.strongest_controls || []).length ? (
            <div style={{ marginTop: 14 }}>
              <div className="ws-block__label">Strongest Controls</div>
              {mat.strongest_controls!.map(c => <div key={c} className="ws-mcontrol"><ShieldCheck size={13} style={{ color: '#067647' }} /> {c}</div>)}
            </div>
          ) : null}
        </div>
      </div>

      <div className="ws-section">
        <div className="ws-section__head"><h2>Prioritized Remediation</h2>
          <button type="button" className="ws-btn ws-btn--sm" onClick={() => onOpenSection!('findings')}>All findings <ChevronRight size={14} /></button></div>
        <div className="ws-card ws-card--pad">
          {(ciso.prioritized_remediation || []).length ? (
            <div className="ws-list">
              {ciso.prioritized_remediation!.map((r, i) => (
                <div key={i} className="ws-list__row" style={{ alignItems: 'flex-start', borderTop: i ? '1px solid var(--ws-line)' : 'none' }}>
                  <span className="ws-rating" style={{ background: PRIORITY_COLOR[r.priority!] || '#6b7280', color: '#fff', flex: 'none' }}>{r.priority}</span>
                  <span className="ws-list__grow">
                    <span className="ws-list__title">{r.item}</span>
                    <span className="ws-list__why">{r.action}</span>
                  </span>
                </div>
              ))}
            </div>
          ) : <p className="ws-muted">No critical or high-severity remediation items identified.</p>}
        </div>
      </div>

      <button type="button" className="ws-btn ws-btn--sm" onClick={() => onOpenSection!('masvs')}>View MASVS posture <ChevronRight size={14} /></button>
    </div>
  )
}

// ───────────────────────────── Developer Guide ───────────────────────────
// Phase 11.95 Task 4 — findings grouped by engineering area from
// results.developer_summary, each with what/why/fix/code example.
export function DeveloperGuidePanel({ results, onOpenCode, onOpenSection }: AnalysisProps) {
  const dev = results.developer_summary || {}
  const groups = [...(dev.groups || [])].sort((a, b) => Number(String(a.priority).slice(1)) - Number(String(b.priority).slice(1)))
  const [open, setOpen] = useState<Record<string, boolean>>(() => (groups[0] ? { [groups[0].area!]: true } : {}))
  if (!groups.length) {
    return <EmptyState title="No developer-actionable groups" body="No findings mapped to engineering areas in this scan." />
  }

  return (
    <div>
      <div className="ws-section__head"><h1>Developer Report</h1>
        <span className="ws-muted">{dev.covered_findings || 0} findings · {groups.length} areas</span></div>
      <p className="ws-muted" style={{ fontSize: 13, marginBottom: 14 }}>
        Findings grouped by engineering area. Each group explains what was found, why it is dangerous, and how to fix it — ordered by priority.
      </p>

      <div className="ws-toolbar" style={{ flexWrap: 'wrap' }}>
        {groups.map(g => (
          <button key={g.area} type="button" className="ws-chip" onClick={() => { setOpen(o => ({ ...o, [g.area!]: true })); document.getElementById(`devg-${g.area}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' }) }}>
            {g.area} <span className="ws-muted">{g.count}</span>
          </button>
        ))}
      </div>

      {groups.map(g => {
        const isOpen = !!open[g.area!]
        const sev = normSev(g.max_severity)
        return (
          <div key={g.area} id={`devg-${g.area}`} className="ws-card ws-section" style={{ overflow: 'hidden' }}>
            <button type="button" className="ws-fcard" style={{ width: '100%', background: 'none', border: 'none', textAlign: 'left', cursor: 'pointer', borderRadius: 0 }}
              onClick={() => setOpen(o => ({ ...o, [g.area!]: !o[g.area!] }))}>
              <span className="ws-fcard__sev" style={{ background: SEV_COLOR[sev] }} />
              <div className="ws-fcard__body">
                <div className="ws-fcard__meta">
                  <SeverityTag severity={sev} />
                  <span className="ws-rating" style={{ background: PRIORITY_COLOR[g.priority!] || '#6b7280', color: '#fff' }}>{g.priority}</span>
                  <SoftTag>{g.count} issue{g.count !== 1 ? 's' : ''}</SoftTag>
                  {g.masvs ? <SoftTag>{g.masvs}</SoftTag> : null}
                </div>
                <div className="ws-fcard__title">{g.area} — {g.blurb}</div>
              </div>
              <ChevronRight size={16} className="ws-muted" style={{ transform: isOpen ? 'rotate(90deg)' : 'none', transition: 'transform .15s', alignSelf: 'center', marginRight: 12 }} />
            </button>

            {isOpen ? (
              <div style={{ padding: '4px 16px 16px' }}>
                {g.count! > (g.what_found || []).length ? <p className="ws-muted">Showing {(g.what_found || []).length} of {g.count} issues in this saved summary. Open Findings to inspect all issues. {onOpenSection ? <button type="button" className="ws-btn ws-btn--sm" onClick={() => onOpenSection!('findings')}>Open Findings</button> : null}</p> : null}
                <div className="ws-block">
                  <div className="ws-block__label">What Was Found</div>
                  <div className="ws-list">
                    {(g.what_found || []).map((w, i) => (
                      <div key={i} className="ws-list__row" style={{ borderTop: i ? '1px solid var(--ws-line)' : 'none' }}>
                        <SeverityTag severity={w.severity} compact />
                        <span className="ws-list__grow"><span className="ws-list__title">{w.title}</span></span>
                        {w.file ? (
                          <button type="button" className="ws-btn ws-btn--sm" onClick={() => onOpenCode && onOpenCode!(w.file, w.line ? [w.line] : [])} title={w.file}>
                            <FileCode2 size={12} /> {String(w.file).split('/').pop()}{w.line ? `:${w.line}` : ''}
                          </button>
                        ) : null}
                      </div>
                    ))}
                  </div>
                </div>
                {g.why_dangerous ? <div className="ws-block"><div className="ws-block__label">Why It's Dangerous</div><p>{g.why_dangerous}</p></div> : null}
                {g.fix ? <div className="ws-block"><div className="ws-block__label">Recommended Fix</div><p>{g.fix}</p></div> : null}
                {g.code_example ? <div className="ws-block"><div className="ws-block__label">Secure Code Example</div><pre className="ws-code">{g.code_example}</pre></div> : null}
              </div>
            ) : null}
          </div>
        )
      })}
    </div>
  )
}

// ───────────────────────────── Ask AI (Phase 11.98) ───────────────────────────
// Conversational analysis over the analyzer evidence. The backend builds context
// automatically (no pasting), reasons over evidence only, persists conversations
// per scan, and degrades to a deterministic answer when no provider is set.
// "No provider-specific code in components" — the panel only uses /api/ai/chat
// plus the generic provider list.
const ASKAI_SUGGESTIONS = [
  'Is this remotely exploitable?',
  'Could this become RCE?',
  'Is this worth reporting?',
  'What manual steps should I perform?',
  'Could this be a false positive?',
  'Generate adb commands.',
  'Compare with MASVS.',
  'Explain like a pentester.',
  'Business impact?',
  'Prioritized remediation?',
]

function AiMessage({ m }: { m: ChatMessage }) {
  const [open, setOpen] = useState(false)
  const meta = m.meta || {}
  if (m.role === 'user') {
    return <div className="ws-chat-msg ws-chat-msg--user"><div className="ws-chat-bubble ws-chat-bubble--user">{m.content}</div></div>
  }
  // A provider was requested but it errored and we fell back to deterministic.
  const providerFailed = meta.mode !== 'llm' && !!meta.note
  return (
    <div className="ws-chat-msg ws-chat-msg--ai">
      <div className="ws-chat-bubble ws-chat-bubble--ai">
        {providerFailed ? (
          <div className="ws-callout ws-callout--fp" style={{ marginBottom: 10 }}>
            <b>Provider failed — showing deterministic answer.</b><br />{meta.note}
          </div>
        ) : null}
        <div className="ws-chat-ans">{m.content}</div>
        <div className="ws-chat-meta">
          <span className="ws-tag ws-tag--soft"><Sparkles size={11} /> Provider: {meta.provider || 'deterministic'}</span>
          {meta.model ? <span className="ws-tag ws-tag--soft">Model: {meta.model}</span> : null}
          <span className="ws-tag ws-tag--soft">{meta.mode === 'llm' ? 'model' : meta.mode === 'error' ? 'error' : 'deterministic'}</span>
          {meta.confidence ? <span className="ws-tag ws-tag--soft">conf: {meta.confidence}</span> : null}
          <span className="ws-tag ws-tag--soft">Cached: {meta.cached ? 'yes' : 'no'}</span>
          {meta.tokens != null ? <span className="ws-tag ws-tag--soft">{meta.token_estimate ? '~' : ''}{meta.tokens} tok</span> : null}
          {meta.generation_ms != null ? <span className="ws-tag ws-tag--soft">{meta.generation_ms}ms</span> : null}
          <button type="button" className="ws-chat-detail-toggle" onClick={() => setOpen(o => !o)}>
            <ChevronDown size={12} style={{ transform: open ? 'rotate(180deg)' : 'none' }} /> details
          </button>
        </div>
        {open ? (
          <div className="ws-chat-detail">
            {meta.reasoning ? <div className="ws-block"><div className="ws-block__label">Reasoning</div><p style={{ whiteSpace: 'pre-wrap' }}>{meta.reasoning}</p></div> : null}
            {(meta.evidence_used || []).length ? (
              <div className="ws-block"><div className="ws-block__label">Evidence used</div>
                <div className="ws-refs">{meta.evidence_used!.map((e, i) => <SoftTag key={i}>{e}</SoftTag>)}</div></div>
            ) : null}
            {meta.limitations ? <div className="ws-block"><div className="ws-block__label">Limitations</div><div className="ws-callout ws-callout--fp">{meta.limitations}</div></div> : null}
          </div>
        ) : null}
      </div>
    </div>
  )
}

export function AskAiPanel({ results, scanId }: AnalysisProps) {
  const nav = useWorkspaceNav()
  const findings = results.findings || []
  const [providers, setProviders] = useState<AiProvider[]>([])
  const [provider, setProvider] = useState('')
  const [convos, setConvos] = useState<Conversation[]>([])
  const [chatId, setChatId] = useState<string | null>(null)
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [input, setInput] = useState('')
  const [selected, setSelected] = useState(() => new Set<string>())
  const [pickerOpen, setPickerOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const threadRef = useRef<HTMLDivElement>(null)
  const seedTokenRef = useRef<number | null>(null)

  const loadConvos = useCallback(() => {
    apiFetch(`/api/ai/chats?scan_id=${scanId}`).then(r => (r.ok ? r.json() : { conversations: [] }))
      .then(d => setConvos(d.conversations || [])).catch(() => {})
  }, [scanId])

  useEffect(() => { fetchAiProviders().then(d => setProviders(d.providers || [])) }, [])
  useEffect(() => { loadConvos() }, [loadConvos])
  useEffect(() => { threadRef.current?.scrollTo({ top: 9e9 }) }, [messages])

  const fid = (f: Finding) => f.id || f.canonical_id || `${f.title || f.name || ''}|${f.file_path || ''}|${f.line || ''}`

  // "Review with AI": a finding seeded from its drawer preselects it as context and
  // prefills an explain prompt, so the Assistant opens with the finding loaded.
  useEffect(() => {
    const seed = nav.aiSeed
    if (!seed || seed.token === seedTokenRef.current) return
    seedTokenRef.current = seed.token
    const f = seed.finding || {}
    setSelected(new Set([fid(f)]))
    setChatId(null)
    setMessages([])
    setInput(`Review this finding — explain the risk and how to remediate it: ${f.title || f.name || ''}`.trim())
    nav.clearAiSeed?.()
  }, [nav.aiSeed])

  const openConvo = async (cid: string) => {
    const r = await apiFetch(`/api/ai/chats/${cid}`)
    if (!r.ok) return
    const c = await r.json()
    setChatId(cid); setMessages(c.messages || [])
  }
  const newConvo = () => { setChatId(null); setMessages([]) }

  const renameConvo = async (cid: string, e: MouseEvent) => {
    e.stopPropagation()
    const title = window.prompt('Rename conversation')
    if (!title) return
    await apiFetch(`/api/ai/chats/${cid}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title }) })
    loadConvos()
  }
  const deleteConvo = async (cid: string, e: MouseEvent) => {
    e.stopPropagation()
    if (!window.confirm('Delete this conversation?')) return
    await apiFetch(`/api/ai/chats/${cid}`, { method: 'DELETE' })
    if (cid === chatId) newConvo()
    loadConvos()
  }

  const send = async (text?: string) => {
    const q = (text ?? input).trim()
    if (!q || busy) return
    setBusy(true)
    const finding_ids = [...selected]
    setMessages(m => [...m, { role: 'user', content: q, meta: {} }])
    setInput('')
    try {
      const r = await apiFetch('/api/ai/chat', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: scanId, question: q, chat_id: chatId, finding_ids, provider: provider || undefined }),
      })
      const env = r.ok ? await r.json() : { answer: 'AI request failed.', mode: 'error' }
      if (env.chat_id && env.chat_id !== chatId) { setChatId(env.chat_id); loadConvos() }
      setMessages(m => [...m, {
        role: 'assistant', content: env.answer || '(no answer)',
        meta: {
          reasoning: env.reasoning, confidence: env.confidence, limitations: env.limitations,
          provider: env.provider, model: env.model, mode: env.mode, cached: env.cached,
          evidence_used: env.evidence_used, tokens: env.tokens, token_estimate: env.token_estimate,
          generation_ms: env.generation_ms, note: env.note,
        },
      }])
    } finally { setBusy(false) }
  }

  return (
    <div className="ws-askai">
      <aside className="ws-askai__side">
        <button type="button" className="ws-btn ws-btn--primary ws-askai__new" onClick={newConvo}><Plus size={14} /> New conversation</button>
        <div className="ws-askai__convos">
          {convos.length ? convos.map(c => (
            <div key={c.chat_id} className={`ws-askai__convo${c.chat_id === chatId ? ' is-active' : ''}`} onClick={() => openConvo(c.chat_id)}>
              <MessageSquare size={13} className="ws-muted" />
              <span className="ws-askai__convo-title">{c.title}</span>
              <span className="ws-askai__convo-count">{c.message_count}</span>
              <button type="button" className="ws-askai__convo-act" title="Rename" onClick={e => renameConvo(c.chat_id, e)}><Pencil size={12} /></button>
              <button type="button" className="ws-askai__convo-act" title="Delete" onClick={e => deleteConvo(c.chat_id, e)}><Trash2 size={12} /></button>
            </div>
          )) : <p className="ws-muted" style={{ fontSize: 12.5, padding: '8px 4px' }}>No conversations yet.</p>}
        </div>
      </aside>

      <div className="ws-askai__main">
        <div className="ws-askai__bar">
          <select className="ws-input" value={provider} onChange={e => setProvider(e.target.value)} aria-label="AI provider">
            <option value="">Auto / Deterministic</option>
            {providers.map(p => <option key={p.id} value={p.id} disabled={!p.available}>{p.name}{p.available ? '' : ' (unavailable)'}</option>)}
          </select>
          <button type="button" className={`ws-chip${selected.size ? ' is-active' : ''}`} onClick={() => setPickerOpen(o => !o)}>
            {selected.size ? `${selected.size} finding${selected.size !== 1 ? 's' : ''} selected` : 'Select findings'} <ChevronDown size={12} />
          </button>
        </div>

        {pickerOpen ? (
          <div className="ws-askai__picker">
            {findings.slice(0, 60).map((f, i) => {
              const id = fid(f)
              return (
                <label key={i} className="ws-askai__pick">
                  <input type="checkbox" checked={selected.has(id)} onChange={e => setSelected(s => { const n = new Set(s); if (e.target.checked) n.add(id); else n.delete(id); return n })} />
                  <SeverityTag severity={f.severity} compact />
                  <span className="ws-askai__pick-title">{f.title || f.name}</span>
                </label>
              )
            })}
          </div>
        ) : null}

        <div className="ws-askai__thread" ref={threadRef}>
          {messages.length ? messages.map((m, i) => <AiMessage key={i} m={m} />) : (
            <div className="ws-askai__welcome">
              <Sparkles size={26} className="ws-muted" />
              <h3>Ask the AI Assistant about this scan</h3>
              <p>Questions are answered from the analyzer evidence only — never fabricated. Select findings to reason across them.</p>
              <div className="ws-askai__suggest">
                {ASKAI_SUGGESTIONS.map(s => <button key={s} type="button" className="ws-chip" onClick={() => send(s)}>{s}</button>)}
              </div>
            </div>
          )}
          {busy ? <div className="ws-chat-msg ws-chat-msg--ai"><div className="ws-chat-bubble ws-chat-bubble--ai ws-muted">Thinking…</div></div> : null}
        </div>

        <div className="ws-askai__input">
          <textarea className="ws-input" rows={2} placeholder="Ask anything about this scan… (evidence-grounded)" value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send() } }} />
          <button type="button" className="ws-btn ws-btn--primary" disabled={busy || !input.trim()} onClick={() => send()}><Send size={15} /></button>
        </div>
      </div>
    </div>
  )
}

function NativeProtection({ label, value, present = 'Detected', absent = 'Not observed' }: { label: string; value?: boolean | null; present?: string; absent?: string }) {
  return <span className={`native-protection native-protection--${value == null ? 'unknown' : value ? 'present' : 'absent'}`}><span>{label}</span><strong>{value == null ? 'Unknown' : value ? present : absent}</strong></span>
}

export function BinaryPanel({ results, onOpenCode }: AnalysisProps) {
  const [page, setPage] = useState(1)
  const [query, setQuery] = useState('')
  const bins = results.binaries || []
  const architectures = (b: NonNullable<ScanResults['binaries']>[number]) => (b.architectures?.length ? b.architectures : [b.arch]).filter(Boolean)
  const filtered = bins.filter(b => [b.name, b.path, ...(b.abi_paths || []), ...architectures(b)].filter(Boolean).join(' ').toLowerCase().includes(query.trim().toLowerCase()))
  const pages = Math.ceil(filtered.length / 20)
  const currentPage = Math.min(page, pages || 1)
  if (!bins.length) return <EmptyState title="No native library results" body="No parsed ELF libraries were retained in this scan." />
  return <section className="native-panel">
    <header className="native-header"><div><span className="native-eyebrow">Binary inspection</span><h1>Native Libraries</h1><p>Explore ELF hardening, architecture coverage and the evidence behind each library.</p></div><span className="native-header-icon"><Cpu size={26} /></span></header>
    <div className="native-metrics">
      <Metric label="Library results" value={bins.length} sub="Retained in this scan" />
      <Metric label="Architectures" value={new Set(bins.flatMap(architectures)).size} sub="Reported ABIs" />
      <Metric label="NX observed" value={bins.filter(b => b.nx === true).length} sub="Non-executable stack" />
      <Metric label="Full RELRO" value={bins.filter(b => b.relro === 'full').length} sub="Relocation protection" />
    </div>
    <details className="ws-card native-guide"><summary><ShieldCheck size={16} /> Understanding these protections <ChevronDown size={14} /></summary><div className="native-guide-grid">
      <p><strong>NX</strong>Limits execution on the stack.</p><p><strong>Stack canary</strong>Guard symbols indicate checks against some stack overwrites.</p><p><strong>RELRO</strong>Protects relocation data; full and partial protection differ.</p><p><strong>FORTIFY</strong>Checked function symbols indicate selected runtime bounds checks.</p>
      <p className="native-guide-note">Grouped ABI results use the backend’s weakest-protection result. Missing symbols alone do not prove exploitability; Unknown means the saved result does not establish the value. Shared-object ELF type does not establish executable PIE.</p>
    </div></details>
    <section className="ws-card native-inventory" aria-label="Native library inventory">
      <div className="native-toolbar"><div><h2>Library inventory <span>{filtered.length}</span></h2><p>Expand a library to inspect symbols and retained file paths.</p></div><label className="native-search"><Search size={16} /><input className="ws-input" aria-label="Search native libraries" placeholder="Search library, ABI or path…" value={query} onChange={e => { setQuery(e.target.value); setPage(1) }} /></label></div>
      <div className="native-list">
        {filtered.slice((currentPage - 1) * 20, currentPage * 20).map((b, i) => <details className="native-library" key={b.path || `${b.name}-${i}`}>
          <summary><span className="native-library-title"><span className="native-library-name"><Cpu size={16} /><strong>{b.name || 'Unnamed library'}</strong></span><span className="native-abis">{architectures(b).join(' · ') || 'Architecture unknown'}</span></span>
            <span className="native-protections"><NativeProtection label="NX" value={b.nx} present="Enabled" absent="Review" /><NativeProtection label="Canary" value={b.stack_canary} /><span className={`native-protection native-protection--${b.relro === 'full' ? 'present' : ['partial', 'none'].includes(b.relro!) ? 'absent' : 'unknown'}`}><span>RELRO</span><strong>{b.relro === 'full' ? 'Full' : b.relro === 'partial' ? 'Partial' : b.relro === 'none' ? 'None' : 'Unknown'}</strong></span><NativeProtection label="FORTIFY" value={b.fortify} /></span><ChevronDown className="native-expand" size={16} />
          </summary>
          <div className="native-library-body">
            <JniEvidence results={results} paths={(b.abi_paths?.length ? b.abi_paths : [b.path]).filter((p): p is string => !!p).map(p => p.replaceAll('\\', '/'))} onOpenCode={onOpenCode} />
            <h3>Hardening evidence</h3>
            <dl className="native-evidence">
              <div><dt>Stack execution / NX</dt><dd>{b.nx == null ? 'Unknown' : b.nx ? 'Non-executable stack' : 'Executable stack / review'}</dd></div>
              <div><dt>ELF type</dt><dd>{b.elf_type || (b.pie == null ? 'Unknown' : b.pie ? 'ET_DYN (shared object / PIE)' : 'Other')}</dd></div>
              <div><dt>Stack canary</dt><dd>{b.stack_canary == null ? 'Unknown' : b.stack_canary ? 'Guard symbol detected' : 'No guard symbol detected'}</dd></div>
              <div><dt>RELRO</dt><dd>{b.relro === 'full' ? 'Full relocation protection' : b.relro === 'partial' ? 'Partial relocation protection' : b.relro === 'none' ? 'No RELRO observed' : 'Unknown'}</dd></div>
              <div><dt>FORTIFY</dt><dd>{b.fortify == null ? 'Unknown' : b.fortify ? 'Checked functions detected' : 'No checked functions detected'}</dd></div>
              <div><dt>Stripped symbols</dt><dd>{b.stripped == null ? 'Unknown' : b.stripped ? 'Debug symbol table not observed' : 'Symbol table retained'}</dd></div>
              <div><dt>RPATH / RUNPATH</dt><dd>{b.rpath == null ? 'Unknown' : b.rpath ? 'Present; review library search paths' : 'Not observed'}</dd></div>
              <div><dt>Retained path</dt><dd className="ws-mono">{b.path || 'Not recorded'}</dd></div>
              <div><dt>Fortified symbols</dt><dd className="ws-mono">{(b.fortify_functions || []).join(', ') || 'None observed'}</dd></div>
              <div><dt>Notable imports</dt><dd className="ws-mono">{(b.dangerous_imports || []).join(', ') || 'None observed'}</dd></div>
            </dl>
            <div className="native-paths"><h3>Library files</h3>{(b.abi_paths?.length ? b.abi_paths : [b.path]).filter(Boolean).map(path => <button type="button" key={path} className="ws-btn ws-btn--sm" disabled={!onOpenCode} onClick={() => onOpenCode?.(path)}><FileCode2 size={14} />Open {path}<ArrowUpRight size={13} /></button>)}</div>
          </div>
        </details>)}
        {!filtered.length ? <EmptyState title="No matching libraries" body="Try a different library name, architecture or path." /> : null}
      </div>
      <footer className="native-pagination"><span>{filtered.length ? `${(currentPage - 1) * 20 + 1}–${Math.min(currentPage * 20, filtered.length)} of ${filtered.length} library results` : '0 library results'}</span>{pages > 1 ? <nav aria-label="Library pages">{Array.from({ length: pages }, (_, i) => <button type="button" key={i} className="ws-btn ws-btn--sm" aria-label={`Library page ${i + 1}`} aria-current={currentPage === i + 1 ? 'page' : undefined} onClick={() => setPage(i + 1)}>{i + 1}</button>)}</nav> : null}</footer>
    </section>
  </section>
}

