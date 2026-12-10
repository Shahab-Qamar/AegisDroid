import { ChevronDown, Globe2, MapPin, Minus, Plus, RotateCcw, Search, Server } from 'lucide-react'
import { useState } from 'react'
import type { ScanResults } from '../../api/results'
import type { OpenCode } from '../../api/source'
import { SourceReference } from './ResearchDetails'

type Lookup = NonNullable<ScanResults['domain_intel']>[number]
type Location = { x: number; y: number; label: string; hosts: Set<string> }

function hasCoordinates(row: Lookup): row is Lookup & { lat: number; lon: number } {
  return typeof row.lat === 'number' && typeof row.lon === 'number' &&
    Number.isFinite(row.lat) && Number.isFinite(row.lon) && Math.abs(row.lat) <= 90 && Math.abs(row.lon) <= 180
}

export function networkHost(url: string) {
  try { return new URL(url).hostname.toLowerCase().replace(/\.$/, '') } catch { return '' }
}

export function NetworkHosts({ hosts, urls, results, query, onQuery, onOpenCode }: {
  hosts: string[]; urls: string[]; results: ScanResults; query: string; onQuery: (value: string) => void; onOpenCode?: OpenCode | null
}) {
  const [zoom, setZoom] = useState(1)
  const [locationKey, setLocationKey] = useState<string | null>(null)
  const [selectedHost, setSelectedHost] = useState('')
  const lookups = new Map<string, Lookup[]>()
  for (const row of results.domain_intel || []) {
    const key = row.domain?.toLowerCase().replace(/\.$/, '') || ''
    lookups.set(key, [...(lookups.get(key) || []), row])
  }
  const locations = new Map<string, Location>()
  const matching = hosts.filter(host => `${host} ${(lookups.get(host) || []).map(row => `${row.ip || ''} ${row.country || ''} ${row.city || ''}`).join(' ')}`.toLowerCase().includes(query.trim().toLowerCase()))
  for (const host of matching) for (const row of lookups.get(host) || []) {
    if (!hasCoordinates(row)) continue
    const key = `${row.lat.toFixed(2)},${row.lon.toFixed(2)}`
    const location = locations.get(key) || { x: (row.lon + 180) * 2, y: (90 - row.lat) * 2, label: [row.city, row.country].filter(Boolean).join(', ') || key, hosts: new Set<string>() }
    location.hosts.add(host)
    locations.set(key, location)
  }
  const placed = new Set([...locations.values()].flatMap(location => [...location.hosts]))
  const unplaced = matching.filter(host => !placed.has(host))
  const selectedLocation = locationKey ? locations.get(locationKey) : undefined
  const visible = locationKey === 'unmapped' ? unplaced : selectedLocation ? matching.filter(host => selectedLocation.hosts.has(host)) : matching
  const ranked = [...locations].sort((a, b) => b[1].hosts.size - a[1].hosts.size)
  const focus = selectedLocation || ranked.find(([, location]) => location.hosts.has(selectedHost))?.[1]
  const label = focus || (locations.size === 1 && !locationKey ? ranked[0][1] : undefined)
  const width = 720 / zoom, height = 360 / zoom
  const x = Math.max(0, Math.min(720 - width, (label?.x ?? 360) - width / 2))
  const y = Math.max(0, Math.min(360 - height, (label?.y ?? 180) - height / 2))
  const selectLocation = (key: string | null) => {
    setLocationKey(locationKey === key ? null : key)
    setSelectedHost('')
  }

  return <div className="network-host-layout">
    <section className="ws-card network-geography" aria-label="Resolved IP locations">
      <div className="network-atlas">
        <div className="network-map-heading">
          <h3><Globe2 size={18} /> IP locations</h3>
          <div className="network-map-controls">
            <button type="button" aria-label="Zoom out" disabled={zoom === 1} onClick={() => setZoom(zoom / 2)}><Minus size={16} /></button>
            <span>{zoom}×</span>
            <button type="button" aria-label="Zoom in" disabled={zoom === 8} onClick={() => setZoom(zoom * 2)}><Plus size={16} /></button>
            <button type="button" aria-label="Reset map" title="Reset map" onClick={() => { setZoom(1); selectLocation(null) }}><RotateCcw size={15} /></button>
          </div>
        </div>
        <div className="network-map-stage">
      <svg className="network-world-map" viewBox={`${x} ${y} ${width} ${height}`} width="720" height="360" aria-label="World map of resolved IP locations">
        <image href="/network-world.svg" width="720" height="360" />
        {[...locations].map(([key, location]) => <g key={key} role="button" tabIndex={0}
          aria-label={`${location.label}, ${location.hosts.size} hosts`} aria-pressed={locationKey === key} data-focus={location === label}
          onClick={() => selectLocation(key)} onKeyDown={event => {
            if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); selectLocation(key) }
          }}>
          <title>{location.label} · {location.hosts.size} hosts</title>
          <circle className="network-halo" cx={location.x} cy={location.y} r={23 / zoom} />
          <circle cx={location.x} cy={location.y} r={14 / zoom} />
          <text x={location.x} y={location.y} textAnchor="middle" dominantBaseline="central" fontSize={12 / zoom}>{location.hosts.size}</text>
        </g>)}
      </svg>
          {label && <span className="network-map-label" style={{
            left: `clamp(25%, ${100 * (label.x - x) / width}%, 75%)`,
            top: `${100 * (label.y - y) / height}%`,
            transform: label.y - y < height / 3 ? 'translate(-50%, 24px)' : 'translate(-50%, calc(-100% - 24px))',
          }}>{label.label} · {label.hosts.size} {label.hosts.size === 1 ? 'host' : 'hosts'}</span>}
        </div>
        <div className="network-map-credit"><span>Approximate IP locations at scan time</span><span>Natural Earth</span></div>
      </div>
      <div className="network-distribution">
        <h3>Host distribution <span>{placed.size} of {matching.length} mapped</span></h3>
        {ranked.map(([key, location]) => <button type="button" key={key} aria-pressed={locationKey === key} onClick={() => selectLocation(key)}>
          <MapPin size={15} /><span>{location.label}</span>
          <progress value={location.hosts.size} max={matching.length} />
          <strong>{location.hosts.size}</strong>
        </button>)}
        {!!unplaced.length && <button type="button" aria-pressed={locationKey === 'unmapped'} onClick={() => selectLocation('unmapped')}>
          <Minus size={15} /><span>Without coordinates</span>
          <progress value={unplaced.length} max={matching.length} />
          <strong>{unplaced.length}</strong>
        </button>}
        {!locations.size && <p className="ws-muted">No saved coordinates for these hosts.</p>}
      </div>
    </section>
    <section className="ws-card network-host-results" aria-label="Host lookup results">
      <div className="network-directory">
        <h3><Server size={17} />{visible.length} {visible.length === 1 ? 'host' : 'hosts'} · {visible.reduce((count, host) => count + (lookups.get(host)?.length || 0), 0)} lookup records</h3>
        <label><Search size={16} /><input type="search" aria-label="Search network records" placeholder="Search host, IP, city or country" value={query} onChange={e => { onQuery(e.target.value); selectLocation(null) }} /></label>
        {locationKey && <button type="button" className="ws-btn ws-btn--sm" onClick={() => selectLocation(null)}>Clear location filter</button>}
      </div>
      <div className="network-directory-list">
      {!visible.length ? <p className="ws-muted">No hosts match the current filters.</p> : null}
      {visible.map(host => <div className="network-host-row" data-selected={selectedHost === host} key={host}>
        <button type="button" className="network-host-name" aria-expanded={selectedHost === host} onClick={() => setSelectedHost(selectedHost === host ? '' : host)}>{host}<ChevronDown aria-hidden="true" size={16} /></button>
        {(lookups.get(host) || []).map((row, i) => <div className="network-host-lookup" key={i}>
          <code>{row.ip || 'IP not recorded'}</code><span>{row.country || 'Country not recorded'}</span>
          <span className="network-lookup-state">Lookup: {row.status || 'not recorded'} · {row.reputation || 'unknown reputation'}</span>
          {selectedHost === host ? <>
            <span className="ws-muted">{[row.city, row.region].filter(Boolean).join(', ') || 'City / region not recorded'}{row.risk_flags?.length ? ` · ${row.risk_flags.join(', ')}` : ''}</span>
            {hasCoordinates(row) ? <div className="network-host-coordinates">
              <span>Saved coordinates <code>{row.lat}, {row.lon}</code></span>
              <a href={`https://www.openstreetmap.org/?mlat=${row.lat}&mlon=${row.lon}#map=12/${row.lat}/${row.lon}`} target="_blank" rel="noopener noreferrer">Open point in OpenStreetMap</a>
            </div> : <span className="ws-muted">Coordinates not recorded</span>}
          </> : null}
        </div>)}
        {!lookups.get(host)?.length ? <span className="ws-muted">Lookup not recorded</span> : null}
        {selectedHost === host ? <div className="network-host-evidence">
          {urls.filter(url => networkHost(url) === host).map(url => <code key={url}>{url}</code>)}
          {[...new Set((results.endpoints_intel || []).filter(row => row.url && networkHost(row.url) === host && row.file).map(row => row.file))].map(file => <SourceReference key={file} file={file} onOpenCode={onOpenCode} />)}
        </div> : null}
      </div>)}
      </div>
    </section>
  </div>
}
