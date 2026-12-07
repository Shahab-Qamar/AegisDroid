import { ShieldCheck } from 'lucide-react'
import './hardening-evidence.css'
import { SourceReference } from './ResearchDetails.tsx'
import type { OpenCode } from '../../api/source'
import { groupProtectionEvidence, protectionArguments, protectionOwner } from './hardening-model.ts'

import type { ProtectionAssessment, ProtectionObservation } from '../../api/source'
const STATES: Record<string, string> = {
  enabled_at_call: 'Enable call observed', disabled_at_call: 'Disable call observed',
  unaffected_at_call: 'Does not change screenshot protection', call_observed: 'Call observed',
  needs_review: 'Arguments unresolved — review needed',
}

function Observations({ rows, onOpenCode }: { rows: ProtectionObservation[]; onOpenCode?: OpenCode | null }) {
  return <>
    {rows.slice(0, 100).map((row, i) => (
      <div key={`${row.file}:${row.line}:${i}`} className="ws-card ws-card--pad" style={{ marginBottom: 8 }}>
        <div style={{ fontWeight: 600 }}>{row.technique === 'screen_protection' ? 'Screenshot-related API' : 'Debugger check'} · {STATES[row.state!] || row.state}</div>
        <div className="ws-muted">Ownership: {protectionOwner(row)} · Runtime enforcement unverified</div>
        <div className="ws-mono" style={{ overflowWrap: 'anywhere' }}><SourceReference file={row.file} line={row.line} snippet={row.snippet} onOpenCode={onOpenCode} /> · {row.method}</div>
        <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{row.snippet}</pre><p className="ws-mono">{row.call}</p>
        <div className="ws-muted">{protectionArguments(row.arguments)} · {row.reason}</div>
      </div>
    ))}
    {rows.length > 100 ? <p className="ws-muted">First 100 of {rows.length} observations in this group shown. Full evidence remains in the saved result and workspace archive.</p> : null}
  </>
}

type Row = ProtectionObservation

function technique(row: Row) {
  if (row.technique === 'anti_debug') return 'Debugger checks'
  if (row.technique !== 'screen_protection') return 'Other calls'
  if (row.call?.includes('setSecure')) return 'Secure rendering'
  return row.call?.includes('Flags') ? 'Screenshot protection' : 'Other calls'
}

export default function HardeningEvidence({ assessment, onOpenCode }: { assessment?: ProtectionAssessment | null; onOpenCode?: OpenCode | null }) {
  const rows = assessment?.observations ?? []
  const { primary, library, unaffected } = groupProtectionEvidence(rows)
  const unresolved = primary.filter(row => row.state === 'needs_review')
  const main = primary.filter(row => row.state !== 'needs_review')
  const skipped = assessment?.skipped_counts
  const status = assessment?.status
  const complete = status === 'completed' && Array.isArray(assessment?.observations)
  const skippedCount = skipped?.over_size_limit != null && skipped.unreadable != null
    ? skipped.over_size_limit + skipped.unreadable : null
  const sections: [string, Row[]][] = [
    ['Application or unclassified', main], ['Unresolved arguments', unresolved],
    ['Library and generated code', library], ['Neutral calls', unaffected],
  ]
  const labels = ['Screenshot protection', 'Secure rendering', 'Debugger checks']
  if (rows.some(row => technique(row) === 'Other calls')) labels.push('Other calls')

  return <section className="ws-section protection-card">
    <div className="protection-title">
      <ShieldCheck size={21} aria-hidden="true"/>
      <h2>App Protection Evidence</h2>
      <span data-status={status}>{status === 'error' ? 'Failed' : status || 'Not recorded'}</span>
    </div>
    {!assessment ? <p>No call-based protection assessment was saved with this scan.</p> : <>
      {!complete && <p>{assessment.reason || 'Full coverage could not be confirmed.'}</p>}
      <dl>
        <div><dt>Smali files read / checked</dt><dd>{assessment.files_read ?? '—'} / {assessment.files_checked ?? '—'}</dd></div>
        <div><dt>Recorded calls</dt><dd>{assessment.observations?.length ?? '—'}</dd></div>
        <div><dt>Over 2 MiB</dt><dd>{skipped?.over_size_limit ?? '—'}</dd></div>
        <div><dt>Unreadable</dt><dd>{skipped?.unreadable ?? '—'}</dd></div>
      </dl>
      <table aria-label="Static protection checks">
        <thead><tr><th>Protection</th><th>Static evidence</th><th>Calls</th></tr></thead>
        <tbody>{labels.map(label => {
          const matches = rows.filter(row => technique(row) === label)
          const grouped = groupProtectionEvidence(matches)
          const signals = [...new Set(grouped.primary.map(row => STATES[row.state!] || row.state || 'Call observed'))]
          const summary = signals.length ? signals.join(' · ')
            : grouped.library.length && grouped.unaffected.length ? 'Library and neutral calls only'
            : grouped.library.length ? 'Library only'
            : grouped.unaffected.length ? 'Neutral calls only'
            : complete ? 'Not observed' : status === 'partial' ? 'No recorded match' : 'Not assessed'
          return <tr key={label}><th scope="row">{label}</th><td>{summary}</td><td>{assessment.observations ? matches.length : '—'}</td></tr>
        })}</tbody>
      </table>
      <p className="protection-note">
        {complete && !rows.length && 'No supported calls were found in the inspected Smali files. '}
        {rows.length > 0 && 'Counts include library and neutral calls. '}
        Static checks cannot confirm whether protection runs or which screens it covers.
      </p>
      {sections.map(([title, items]) => items.length ? <details key={title} open={items === main}>
        <summary>{title} ({items.length})</summary>
        {items === library && <p>Library calls do not establish protection of the application’s screens.</p>}
        <Observations rows={items} onOpenCode={onOpenCode} />
      </details> : null)}
      <details><summary>Coverage and limitations</summary>
        {complete && assessment.reason && <p>{assessment.reason}</p>}
        <p>Checks cover Android window flags, secure rendering surfaces and debugger calls. Reachability and runtime enforcement are unverified. Older scans may use path hints for ownership. A dash means the value was not recorded.</p>
        {assessment.skipped_files?.map((row, i) => <div key={i} className="ws-mono">{row.file} — {row.reason === 'over_size_limit' ? 'Over 2 MiB' : 'Unreadable'}</div>)}
        {skippedCount != null && skippedCount > (assessment.skipped_files?.length || 0) && <p>Saved paths cover {assessment.skipped_files?.length || 0} of {skippedCount} skipped files.</p>}
      </details>
    </>}
  </section>
}
