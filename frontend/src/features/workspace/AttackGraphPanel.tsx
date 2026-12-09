import type { AttackGraph, ScanResults } from '../../api/results'
import type { OpenCode } from '../../api/source'
import { useEffect, useId, useRef, useState } from 'react'
import { EmptyState, SeverityTag } from './ui.tsx'
import { isResourceConstantTarget } from './evidence-model.ts'
import './attack-graph.css'

// Layout only: relationships and membership come exclusively from the saved V2 graph.
export function layoutGraph(graph: AttackGraph) {
  const nodes = graph.nodes || []
  const ids = new Set(nodes.map(n => n.id))
  const edges = (graph.edges || []).filter(e => ids.has(e.source) && ids.has(e.target))
  const depth = new Map<string, number>()
  function level(id: string, visiting = new Set<string>()): number {
    if (depth.has(id)) return depth.get(id)!
    if (visiting.has(id)) return 0
    const next = new Set(visiting).add(id)
    const parents = edges.filter(e => e.target === id && !['protects', 'weakens'].includes(e.relation))
    const value = parents.length ? 1 + Math.max(...parents.map(e => level(e.source, next))) : 0
    depth.set(id, value)
    return value
  }
  const supports = nodes.filter(n => n.metadata?.role === 'supporting')
  const fixes = nodes.filter(n => n.metadata?.role === 'mitigation')
  const rows = new Map<number, number>()
  const main = nodes.filter(n => !supports.includes(n) && !fixes.includes(n)).map(n => {
    const column = level(n.id)
    const row = rows.get(column) || 0
    rows.set(column, row + 1)
    return { ...n, x: 24 + column * 330, y: (supports.length ? 228 : 28) + row * 180 }
  })
  const width = Math.max(600, ...main.map(n => n.x + 280), Math.max(supports.length, fixes.length) * 298)
  const bottom = Math.max(28, ...main.map(n => n.y + 132))
  function branchRow(items: typeof nodes, y: number) {
    return items.map((n, i) => ({ ...n, x: (i + .5) * width / items.length - 125, y }))
  }
  const positioned = [...main, ...branchRow(supports, 20), ...branchRow(fixes, bottom + 76)]
  return { nodes: positioned, edges, width, height: Math.max(220, ...positioned.map(n => n.y + 152)) }
}

export function resolveChainMember(results: ScanResults, ref?: string) {
  if (!ref) return { ambiguous: false, finding: undefined }
  const findings = (results.findings || []).filter(f => !f.is_attack_chain && (f.canonical_id || f.rule_id || f.id) === ref)
  const secrets = [...(results.secrets || []), ...(results.suppressed_secrets || [])].filter(s => {
    const legacyAlias = s.id ? `APKLEAKS-SECRET-${s.id}`.toUpperCase().replace(/ /g, '_') : ''
    return s.intelligence?.finding_id === ref || legacyAlias === ref
  })
  const matches = [...findings, ...secrets]
  return { ambiguous: matches.length > 1, finding: matches.length === 1 ? matches[0] : undefined }
}

export default function AttackGraphPanel({ results, onOpenCode }: { results: ScanResults; onOpenCode?: OpenCode }) {
  const chains = results.attack_chains_v2 || []
  const [chainId, setChainId] = useState('')
  const [nodeId, setNodeId] = useState('')
  const [tab, setTab] = useState('findings')
  const [zoom, setZoom] = useState<number | null>(null)
  const [viewportWidth, setViewportWidth] = useState(0)
  const viewport = useRef<HTMLDivElement>(null)
  const marker = useId().replace(/:/g, '')
  const panelId = useId()
  const chain = chains.find(c => c.id === chainId) || chains[0]
  const savedGraph = chain?.graph || {}
  const graph = layoutGraph(savedGraph)
  const nodes = savedGraph.nodes || []
  const vertical = viewportWidth > 0 && viewportWidth < 440 && graph.nodes.every(n => n.y === 28)
  if (vertical) {
    graph.nodes.sort((a, b) => a.x - b.x).forEach((node, index) => {
      node.x = 24
      node.y = 24 + index * 186
    })
    graph.width = 298
    graph.height = graph.nodes.length * 186
  }
  useEffect(() => {
    const element = viewport.current
    if (!element) return
    const fit = () => setViewportWidth(element.clientWidth)
    fit()
    const observer = new ResizeObserver(fit)
    observer.observe(element)
    return () => observer.disconnect()
  }, [chain?.id, graph.nodes.length])
  if (!chain) return <EmptyState title="No V2 attack graph saved" body="This scan has no saved V2 chains. Open Attack Chains for any other retained paths." />
  const scale = zoom ?? (viewportWidth ? Math.min(1, Math.max(1, viewportWidth - 24) / graph.width) : 1)
  const selected = (savedGraph.nodes || []).find(n => n.id === nodeId)
  const byId = Object.fromEntries((savedGraph.nodes || []).map(n => [n.id, n]))
  const relationships = graph.edges
  const findingNodes = nodes.filter(n => n.type === 'Finding')
  const chainFinding = (results.findings || []).find(f => f.is_attack_chain && (f.attack_chain_id === chain.id || f.canonical_id === chain.id))
  const references = chain.evidence_references || []
  const selectedMember = resolveChainMember(results, selected?.ref)
  const evidence = selected?.ref ? references.filter(e => e.finding === selected.ref) : []
  const unmatched = references.filter(e => !e.finding || !findingNodes.some(n => n.ref === e.finding))
  const mitigations = [...new Set([...(chain.mitigations || []), ...(savedGraph.nodes || []).filter(n => n.metadata?.role === 'mitigation').map(n => n.label).filter((label): label is string => !!label)])]
  const proof = ({ heuristic: 'Heuristic association', 'manifest-only': 'Manifest / configuration evidence',
    'method-reachable': 'Method reachability · data flow not proven', proven: 'Static flow evidence' } as Record<string, string>)[chain.reachability_proof!] || 'Evidence basis not recorded'
  const sourceButton = (e: typeof references[number], key: number) => <div key={key} className="attack-graph-source">
    {e.file && !isResourceConstantTarget(e.file, '') && onOpenCode
      ? <button className="ws-btn ws-btn--sm" type="button" onClick={() => onOpenCode(e.file!, e.line! > 0 ? [e.line!] : [])}>View source · {e.file}{e.line! > 0 ? `:${e.line}` : ''}</button>
      : <span className="ws-muted">Source location not available</span>}
  </div>
  const selectNode = (id: string) => {
    setNodeId(id)
    Array.from(viewport.current?.querySelectorAll<HTMLElement>('[data-node-id]') || []).find(element => element.dataset.nodeId === id)?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  }

  return <section className="attack-graph-panel">
    <div className="ws-section__head"><h1>Attack Graph</h1><SeverityTag severity={chain.severity} /></div>
    <p className="ws-muted">Static analysis suggests this path. Exploitation has not been confirmed.</p>
    <label className="attack-graph-selector">Attack chain
      <select className="ws-input" value={chain.id} onChange={e => { setChainId(e.target.value); setNodeId(''); setZoom(null); setTab('findings') }}>
        {chains.map(c => <option key={c.id} value={c.id}>{c.name || c.id}</option>)}
      </select>
    </label>
    <div className="attack-graph-status">
      <span className="ws-tag">{proof}</span>
      <span className="ws-tag">{chain.blocked === true ? 'Blocker recorded' : chain.blocked === false ? 'No blocker recorded' : 'Blocker status not recorded'}</span>
      <span className="ws-muted">Confidence: {chain.overall_confidence == null ? 'Not recorded' : `${chain.overall_confidence}/100`}</span>
    </div>
    {chain.summary && <p className="attack-graph-summary">{chain.summary}</p>}
    {graph.nodes.length ? <div className="ws-card attack-graph-view">
      <div className="attack-graph-controls">
        <div><strong>Attack path</strong><span className="ws-muted">Select a node to inspect its evidence below.</span></div>
        <div className="attack-graph-zoom" role="group" aria-label="Graph zoom">
          <button type="button" className="ws-btn ws-btn--sm" aria-label="Zoom out" disabled={scale <= .2} onClick={() => setZoom(Math.max(.2, scale - .15))}>−</button>
          <output aria-label="Zoom level">{Math.round(scale * 100)}%</output>
          <button type="button" className="ws-btn ws-btn--sm" onClick={() => { setZoom(null); viewport.current?.scrollTo({ top: 0, left: 0 }) }}>Fit</button>
          <button type="button" className="ws-btn ws-btn--sm" aria-label="Zoom in" disabled={scale >= 1.5} onClick={() => setZoom(Math.min(1.5, scale + .15))}>+</button>
        </div>
      </div>
      <div ref={viewport} className="attack-graph-scroll" tabIndex={0} role="region" aria-label="Attack graph, scroll to explore">
        <div className="attack-graph-scaled" style={{ width: graph.width * scale, height: graph.height * scale }}>
          <div className="attack-graph-canvas" style={{ width: graph.width, height: graph.height, transform: `scale(${scale})` }}>
            <svg width={graph.width} height={graph.height} aria-hidden="true">
              <defs>{['path', 'supporting', 'mitigation'].map(kind =>
                <marker key={kind} id={marker + kind} className={`attack-graph-edge is-${kind}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
                  <polygon points="0,0 10,5 0,10" fill="currentColor" />
                </marker>)}</defs>
              {graph.edges.map((edge, i) => {
                const a = graph.nodes.find(n => n.id === edge.source)!
                const b = graph.nodes.find(n => n.id === edge.target)!
                const kind = edge.relation === 'weakens' ? 'supporting' : edge.relation === 'protects' ? 'mitigation' : 'path'
                const across = a.y === b.y && b.x > a.x
                const down = b.y >= a.y
                const x1 = a.x + (across ? 250 : 125), y1 = a.y + (across ? 66 : down ? 132 : 0)
                const x2 = b.x + (across ? 0 : 125 + Math.max(-95, Math.min(95, (a.x - b.x) / 4)))
                const y2 = b.y + (across ? 66 : down ? 0 : 132)
                const mid = (y1 + y2) / 2
                return <g key={i} className={`attack-graph-edge is-${kind}`}>
                  <path d={`M${x1},${y1} C${x1},${mid} ${x2},${mid} ${x2},${y2}`} markerEnd={`url(#${marker + kind})`} />
                  <text x={(x1 + x2) / 2 + (vertical ? 36 : 0)} y={(y1 + y2) / 2 - 8} textAnchor="middle">{edge.label || edge.relation}</text>
                </g>
              })}
            </svg>
            {graph.nodes.map(n => <button key={n.id} type="button" data-node-id={n.id} data-type={n.type} className={`attack-graph-node${nodeId === n.id ? ' is-selected' : ''}${n.metadata?.role === 'supporting' ? ' is-supporting' : n.metadata?.role === 'mitigation' ? ' is-mitigation' : ''}`}
              style={{ left: n.x, top: n.y }} aria-pressed={nodeId === n.id} onClick={() => setNodeId(n.id)}>
              <span>{n.metadata?.role === 'mitigation' ? 'Suggested fix' : n.type === 'EntryPoint' ? 'Entry point' : n.type === 'Goal' ? 'Potential impact' : n.metadata?.role === 'supporting' ? 'Supporting finding' : n.type}</span><strong>{n.label}</strong>
            </button>)}
          </div>
        </div>
      </div>
      <div className="attack-graph-legend">
        <span className="is-path">Attack path</span>
        {graph.edges.some(e => e.relation === 'weakens') && <span className="is-supporting">Supporting evidence</span>}
        {graph.edges.some(e => e.relation === 'protects') && <span className="is-mitigation">Suggested mitigation</span>}
      </div>
    </div> : <EmptyState title="Graph not retained" body="This chain has no saved graph. Its other details remain available in Attack Chains." />}

    {selected && <div className="ws-card attack-graph-detail" role="region" aria-label="Selected graph node" aria-live="polite">
      <div className="ws-section__head"><h2>{selected.label}</h2><button type="button" className="ws-btn ws-btn--sm" onClick={() => setNodeId('')}>Clear selection</button></div>
      <p>{selected.metadata?.role === 'mitigation' ? 'Suggested fix, not a verified control' : selected.type === 'Goal' ? 'Potential impact · not a verified outcome' : selected.type}</p>
      {selected.ref && <p className="ws-mono">{selected.ref}</p>}
      {selectedMember.ambiguous && <p className="ws-callout">Ambiguous historical member reference: multiple rows match. Saved source references cannot identify a unique member.</p>}
      {evidence.length ? evidence.map(sourceButton) : <p className="ws-muted">No direct source reference is saved for this node.</p>}
    </div>}
    <div className="ws-card attack-graph-detail">
      <div className="attack-graph-tabs" role="tablist" aria-label="Chain details">
        {[['findings', `Chain Findings (${findingNodes.length})`], ['fixes', `Suggested Fixes (${mitigations.length})`]].map(([id, label]) =>
          <button key={id} type="button" role="tab" id={`${panelId}-${id}`} aria-selected={tab === id} aria-controls={`${panelId}-panel`} tabIndex={tab === id ? 0 : -1} className={`ws-btn${tab === id ? ' ws-btn--primary' : ''}`} onClick={() => setTab(id)} onKeyDown={event => {
            const ids = ['findings', 'fixes']
            const index = ids.indexOf(id)
            const next = event.key === 'ArrowRight' ? ids[(index + 1) % ids.length] : event.key === 'ArrowLeft' ? ids[(index + ids.length - 1) % ids.length] : event.key === 'Home' ? ids[0] : event.key === 'End' ? ids[ids.length - 1] : null
            if (next) { event.preventDefault(); setTab(next); document.getElementById(`${panelId}-${next}`)?.focus() }
          }}>{label}</button>)}
      </div>
      <div role="tabpanel" id={`${panelId}-panel`} aria-labelledby={`${panelId}-${tab}`} tabIndex={0}>
        {tab === 'findings' && (findingNodes.length ? <div className="attack-graph-table-scroll"><table className="attack-graph-table">
          <thead><tr><th>Finding</th><th>Saved role</th><th>Severity</th><th>Source evidence</th></tr></thead>
          <tbody>{findingNodes.map(n => {
            const resolved = resolveChainMember(results, n.ref)
            const member = !resolved.ambiguous && n.ref ? chainFinding?.attack_chain_members?.find(f => f.id === n.ref) : undefined
            const finding = resolved.finding
            const severity = finding?.severity || member?.severity
            const role = n.ref && chain.required_findings?.includes(n.ref) ? 'Required' : n.ref && chain.supporting_findings?.includes(n.ref) ? 'Supporting' : n.metadata?.role === 'supporting' ? 'Supporting' : 'Not recorded'
            const nodeEvidence = n.ref ? references.filter(e => e.finding === n.ref) : []
            return <tr key={n.id} className={n.id === nodeId ? 'is-selected' : ''}>
              <td><button type="button" className="attack-graph-finding" aria-pressed={n.id === nodeId} onClick={() => selectNode(n.id)}>{n.label || member?.title || n.ref || n.id}</button>{resolved.ambiguous && <span className="ws-muted">Ambiguous member reference</span>}</td>
              <td>{role}</td><td>{severity ? <SeverityTag severity={severity} /> : <span className="ws-muted">Not recorded</span>}</td>
              <td>{nodeEvidence.length ? nodeEvidence.map(sourceButton) : <span className="ws-muted">Not recorded</span>}</td>
            </tr>
          })}</tbody>
        </table></div> : <p className="ws-muted">No finding nodes saved for this chain.</p>)}
        {tab === 'findings' && unmatched.length > 0 && <section>
          <h3>Source evidence without a matching finding</h3>
          {unmatched.map(sourceButton)}
        </section>}
        {tab === 'fixes' && <><p className="ws-muted">Suggested actions from this saved chain, not verified controls in the app.</p>{mitigations.length ? <ul>{mitigations.map(m => <li key={m}>{m}</li>)}</ul> : <p className="ws-muted">No suggested fixes recorded.</p>}</>}
      </div>
    </div>
    <details className="ws-card attack-graph-detail"><summary>All saved relationships ({relationships.length})</summary>
      <ul className="attack-graph-links">{relationships.map((e, i) => <li key={i}><span>{byId[e.source].label}</span><b>{e.label || e.relation} →</b><span>{byId[e.target].label}</span></li>)}</ul>
    </details>
    {(chain.blocked_by?.length as number) > 0 && <div className="ws-callout">Recorded blockers: {chain.blocked_by!.join(', ')}</div>}
  </section>
}
