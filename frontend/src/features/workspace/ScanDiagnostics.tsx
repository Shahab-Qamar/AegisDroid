import type { EngineStatus, ScanResults } from '../../api/results'
const FRAMEWORKS: Record<string, string> = { react_native: 'React Native', flutter: 'Flutter', cordova: 'Cordova / Ionic', xamarin: 'Xamarin', native: 'No supported framework identified' }

export function executionLabel(engine?: EngineStatus | null) {
  if (!engine) return 'Not recorded'
  if (engine.execution_status) return engine.execution_status
  if (engine.error) return 'error'
  if (engine.ran === true) return 'completed'
  if (engine.ran === false) return 'not completed'
  return 'Not recorded'
}

export default function ScanDiagnostics({ results }: { results: ScanResults }) {
  const metrics = results.scan_metrics || {}
  const engines = { ...(results.sast_engines || {}) }
  if (!engines.Semgrep && metrics.semgrep) engines.Semgrep = metrics.semgrep
  for (const [name, key] of ([['Data flow', 'taint'], ['Dependencies (OSV)', 'osv'], ['VirusTotal', 'virustotal']] as const)) {
    if (metrics[key]) engines[name] = metrics[key]
  }
  const framework = results.framework
  const metadata = results.react_native || results.flutter
  const modules = Object.entries(metrics.modules || {})
  return <section className="ws-card ws-card--pad ws-section" aria-label="Framework and scan diagnostics">
    <h2>Framework and Analysis Coverage</h2>
    <p><strong>Framework: </strong>{FRAMEWORKS[framework?.type as string] || framework?.type || 'Not recorded'}</p>
    {(framework?.details || []).map((detail, i) => <p key={i} className="ws-muted">{detail}</p>)}
    <p className="ws-muted">Framework identification is not proof of a vulnerability or complete source coverage.</p>
    {Object.keys(engines).length ? <div className="ws-list">{Object.entries(engines).map(([name, engine]) => <div key={name} className="ws-block">
      <strong>{name}: {executionLabel(engine)}</strong>
      {(engine.reason || engine.error) ? <div className="ws-muted">{engine.reason || engine.error}</div> : null}
      {engine.configs?.length ? <div className="ws-mono" style={{ overflowWrap: 'anywhere' }}>Rule packs: {engine.configs.join(', ')}</div> : null}
    </div>)}</div> : <p className="ws-muted">Engine execution status was not recorded in this saved scan.</p>}
    <details>
      <summary>Scan diagnostics and stage timings</summary>
      <p className="ws-muted">Analysis-stage durations may overlap. They exclude queue time and may exclude preparation; do not sum them as end-to-end time.</p>
      {Object.entries(results.decompile_info?.tool_status || {}).map(([tool, state]) => <p key={tool}>{tool}: {state}</p>)}
      {(results.decompile_info?.errors || []).map((error, i) => <p key={i} className="ws-muted">Preparation: {error}</p>)}
      {modules.length ? <div className="ws-list">{modules.map(([name, data]) => <div className="ws-kv__row" key={name}><span>{name.replaceAll('_', ' ')}</span><span>{Number.isFinite(data.duration_ms) ? `${(data.duration_ms! / 1000).toFixed(1)} s` : 'Not recorded'}{data.execution_status || data.ran != null ? ` · ${executionLabel(data)}` : ''}{data.reason || data.error ? ` · ${data.reason || data.error}` : ''}</span></div>)}</div> : <p>Stage timings not recorded.</p>}
      {metadata ? <div className="ws-block"><strong>Framework artifacts</strong>
        {(metadata.bundles || []).map(path => <div key={path} className="ws-mono" style={{ overflowWrap: 'anywhere' }}>{path}</div>)}
        <p className="ws-muted">Source files recorded: {metadata.src_files ?? 'Not recorded'} · Source availability limits analysis. Artifact strings are not full source recovery.</p>
      </div> : null}
    </details>
  </section>
}
