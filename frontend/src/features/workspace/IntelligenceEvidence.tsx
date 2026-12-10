import { Calculator, Fingerprint, Target, Boxes, Cpu, ShieldAlert } from 'lucide-react'
import type { ScanResults } from '../../api/results'
import type { Finding } from '../../api/findings'
import type { OpenCode } from '../../api/source'
import { Disclosure, Fields, MoreRows, SourceReference, safeExternal } from './ResearchDetails.tsx'

export function AssessmentDetails({ results }: { results: ScanResults }) {
  const score = results.score || {}, trust = results.trust_score || {}
  return <Disclosure icon={Calculator} title="Assessment context and calculation details">{() => <>
    <p className="ws-muted">Saved scanner assessments, not exploitation probabilities. Counts can refer to different analysis populations.</p>
    <Fields rows={[
      ['Grade reason', score.grade_reason], ['Total deductions', score.total_deducted], ['Secret deductions', score.secret_deductions], ['Chain penalty', score.chain_penalty], ['Bonus', score.total_bonus],
      ['Attack surface', results.attack_surface_score?.score], ['Surface rating', results.attack_surface_score?.rating],
      ['Exploitability assessment', results.exploitability_score?.score], ['Exploitability reasoning', results.exploitability_score?.reason], ['Trust meaning', trust.meaning],
    ]} />
    {(results.attack_surface_score?.factors || []).map((reason, i) => <p key={i}>{reason}</p>)}
    <Fields rows={Object.entries(trust.factors || {}).map(([k, v]) => [k.replaceAll('_', ' '), v])} />
    <MoreRows rows={Object.entries(score.factors || {})} render={([name, factor], i) => <p key={i}>{name.replaceAll('_', ' ')}: {'count' in factor ? factor.count : 'Count not recorded'} · {'status' in factor ? factor.status : 'Status not recorded'}</p>} />
    <MoreRows rows={(score.bonuses || []).filter((v): v is [string, number] => Array.isArray(v) && typeof v[0] === 'string' && typeof v[1] === 'number')} render={(bonus, i) => <p key={i}>{bonus[0]} · {bonus[1]}</p>} />
    <Fields rows={Object.entries(score.deductions || {}).map(([k, v]) => [k, `${v.count ?? 'Not recorded'} findings · ${v.total ?? 'Not recorded'} deduction · ${v.curve || 'curve not recorded'}`])} />
    <Fields rows={Object.entries(results.finding_accounting?.labels || {}).map(([k, label]) => [label, results.finding_accounting?.[k as 'fp_removed_pre_triage' | 'findings_suppressed_display']])} />
  </>}</Disclosure>
}

export function OwnershipDetails({ finding: f }: { finding: Finding }) {
  return <Disclosure icon={Fingerprint} title="Ownership reasoning">{() => <Fields rows={[
    ['Finding owner', f.owner_type || f.ownership_label || 'Unknown'], ['Owner name', f.owner_name], ['Reason', f.owner_reason || 'Not recorded'], ['Confidence', f.owner_confidence], ['Matched namespace', f.matched_package_prefix],
  ]} />}</Disclosure>
}
export function BountyDetails({ finding: f }: { finding: Finding }) {
  const b = f.bug_bounty
  if (!b) return null
  return <Disclosure icon={Target} title="Why this research assessment">{() => <>
    <Fields rows={[
      ['Review priority', b.review_priority], ['Research value', b.research_value], ['Verification effort', b.verification_effort], ['Business impact', b.business_impact], ['Recommended next step', b.recommended_next_step], ['Reportability score', b.reportability_score], ['Policy', b.policy], ['Version', b.version],
    ]} /><MoreRows rows={b.reasoning?.length ? b.reasoning : [...(b.positive_signals || []).map(v => `Positive: ${typeof v === 'string' ? v : v.reason || v.name || 'Recorded signal'}`), ...(b.negative_signals || []).map(v => `Negative: ${typeof v === 'string' ? v : v.reason || v.name || 'Recorded signal'}`)]} render={(reason, i) => <p key={i}>{reason}</p>} />
    <p className="ws-muted">Heuristic prioritization only; program scope, validity and acceptance require manual review.</p>
  </>}</Disclosure>
}

type Dependency = { assessment_status?: string; name?: string; artifact?: string; version?: string; ecosystem?: string; source?: string; unqueried?: boolean; vulnerabilities?: {id?: string; summary?: string}[]; vuln_count?: number }
export function DependencyEvidence({ results, onOpenCode }: { results: ScanResults; onOpenCode?: OpenCode | null }) {
  const deps = results.dependencies
  const error = results.scan_metrics?.osv?.error
  return <Disclosure icon={Boxes} title="Dependency inventory and OSV lookup coverage">{() => <>
    <p className="ws-muted">Separate from application components and CVE-MAP binaries. Legacy “safe” buckets may include failed or unqueried lookups; absence of matches is not proof of safety.</p>
    <p>{deps ? `${deps.total ?? 'Unknown'} dependencies retained · ${deps.queried ?? 'Unknown'} selected for lookup (not proof of successful queries)` : 'Dependency inventory not recorded.'}</p>
    {error ? <p>Lookup incomplete: {error}</p> : null}
    <MoreRows rows={(deps?.deps || []).filter((d): d is Dependency => !!d && typeof d === 'object')} render={(d, i) => <div className="ws-block" key={i}>
      <strong>{d.name || d.artifact || 'Unnamed package'} {d.version || 'Version not recorded'}</strong><p>{d.ecosystem || 'Ecosystem not recorded'} · {d.assessment_status === 'unknown' ? 'Lookup incomplete / unknown' : d.assessment_status === 'no_known_matches' ? 'No known matches' : d.unqueried ? 'Unqueried' : error && !d.assessment_status ? 'Lookup incomplete / unknown' : d.vuln_count != null ? `${d.vuln_count} retained matches; saved query metadata only` : 'Lookup outcome not recorded'}</p>
      <SourceReference file={d.source} onOpenCode={d.source?.replaceAll('\\', '/').includes('/') ? onOpenCode : undefined} />{d.source && !d.source.replaceAll('\\', '/').includes('/') ? <p className="ws-muted">Only a source basename was retained; resolve it uniquely in Source Explorer.</p> : null}
      <MoreRows rows={d.vulnerabilities || []} render={(v, j) => <p key={j}>{v.id} · {v.summary}</p>} />
    </div>} />
  </>}</Disclosure>
}

export function JniEvidence({ results, paths, onOpenCode }: { results: ScanResults; paths: string[]; onOpenCode?: OpenCode | null }) {
  const rows = (results.jni_surface || []).filter(row => row.path && paths.includes(row.path.replaceAll('\\', '/')))
  if (!rows.length) return null
  return <Disclosure icon={Cpu} title={`JNI surface evidence (${rows.length})`}>{() => <>
    <p className="ws-muted">Recorded symbols and registration indicators, not proof of runtime coverage.</p>
    <MoreRows rows={rows} render={(row, i) => <div key={i} className="ws-block"><SourceReference file={row.path} onOpenCode={onOpenCode} /><Fields rows={[
      ['Native methods retained', row.static_method_count], ['JNI_OnLoad', row.has_jni_onload == null ? 'Not recorded' : String(row.has_jni_onload)], ['RegisterNatives', row.uses_register_natives == null ? 'Not recorded' : String(row.uses_register_natives)], ['Dynamic registration', row.dynamic_registration == null ? 'Not recorded' : String(row.dynamic_registration)],
    ]} /><MoreRows rows={row.static_methods || []} render={(method, j) => <div className="ws-mono" style={{ overflowWrap: 'anywhere' }} key={j}>{method}</div>} /></div>} />
  </>}</Disclosure>
}

export function ReputationEvidence({ results }: { results: ScanResults }) {
  const vt = results.virustotal
  const reports = [vt?.main, ...(vt?.dex_files || [])].filter((r): r is NonNullable<typeof r> => !!r)
  return <div className="ws-card ws-card--pad">
    <p className="ws-muted">Saved hash reputation, not a guarantee about safety. Main binary and embedded DEX reports are separate.</p>
    {!reports.length ? <p>{vt?.error || 'Hash report not recorded or lookup not configured.'}</p> : null}
    <MoreRows rows={reports} render={(r, i) => <div key={i} className="ws-block"><strong>{i === 0 && vt?.main ? 'Main binary' : r.filename || 'Embedded DEX'}: {r.verdict || 'Unknown'}</strong>
      <Fields rows={[
        ['Hash', r.hash], ['Malicious', r.malicious], ['Suspicious', r.suspicious], ['Detection ratio', r.detection_ratio], ['Analysis date', r.last_analysis_date || 'Not recorded'], ['Threat label', r.threat_label], ['Family', r.family], ['Lookup error', r.error],
      ]} />{safeExternal(r.permalink) ? <a href={safeExternal(r.permalink)} target="_blank" rel="noopener noreferrer">Open saved hash reputation ↗</a> : null}
      <Disclosure icon={ShieldAlert} title="Recorded engine evidence">{() => <MoreRows rows={r.engines || []} render={(e, j) => <p key={j}>{e.engine}: {e.category} · {e.result}</p>} />}</Disclosure>
    </div>} />
  </div>
}
