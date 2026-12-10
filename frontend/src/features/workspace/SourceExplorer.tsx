import type { LucideIcon } from 'lucide-react'
import type { ScanResults } from '../../api/results'
import type { OpenCode } from '../../api/source'
import type { TreeNode as ModelNode, Badge as GraphBadge, Overlay } from './source-explorer-model.ts'
type FileManifest = string[] | { [key: string]: FileManifest | string | number | null } | string | number | null
interface TreeProps { node: ModelNode; depth: number; expanded: Set<string>; toggle: (path: string) => void; onOpen: (path: string) => void; overlay: Overlay; filters: { catSet?: Set<string> | null; query?: string }; selected: string | null }
/**
 * Source Explorer + Security Explorer (Aegis Droid 2.0, Phase 2.3).
 *
 * The investigation workspace: a lazy file TREE (built client-side from the existing
 * `/api/scans/{id}/files` manifest) with intelligence BADGES (from the backend
 * `results.source_explorer` overlay), a Security Explorer pane that filters the tree
 * by security category, breadcrumb + search, persisted expand state, and one-click
 * "open file" via the existing code viewer (`onOpenCode`). Finding → source jumps
 * (`nav.openSource` / `openInExplorer`) make the tree expand to + select the file.
 *
 * Reuses, does not duplicate: the file API, the CodeBlockViewer (via onOpenCode), the
 * Ownership/Confidence/Evidence metadata already on findings, and the source_explorer
 * overlay. This panel replaces the former flat "Code Browser".
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ChevronRight, ChevronDown, Folder, FolderOpen, FileCode2, FileText, FileJson,
  Image as ImageIcon, Search, KeyRound, Globe, Fingerprint, Boxes, Cpu, ArrowUpRight,
} from 'lucide-react'
import { apiFetch } from '../../lib/auth'
import { EmptyState } from './ui.tsx'
import { useWorkspaceNav } from './workspace-context.tsx'
import {
  buildTree, buildOverlay, badgeForNode, nodePasses, filterPathSet,
  ancestorsOf, resolveManifestPath, normalizePath, SEV_COLOR,
  QUICK_FILTERS, EXPLORER_EXTENSIONS,
} from './source-explorer-model.ts'

// Backend may return {jadx:[…], apktool:[…]} or a flat list — flatten to paths.
function flattenManifest(files: FileManifest): string[] {
  if (Array.isArray(files)) return files
  const out: string[] = []
  const walk = (node: FileManifest, prefix: string) => {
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

const LANG_ICON: Record<string, LucideIcon> = {
  java: FileCode2, kt: FileCode2, kts: FileCode2,
  h: FileCode2, smali: FileCode2, dart: FileCode2, js: FileCode2,
  jsx: FileCode2, ts: FileCode2, tsx: FileCode2, gradle: FileCode2,
  json: FileJson, yaml: FileText, yml: FileText, xml: FileText,
  properties: FileText, txt: FileText, md: FileText,
  png: ImageIcon, jpg: ImageIcon, jpeg: ImageIcon, webp: ImageIcon, gif: ImageIcon,
}
function fileIcon(name: string) {
  const ext = name.slice(name.lastIndexOf('.') + 1).toLowerCase()
  return LANG_ICON[ext] || FileText
}

// The Security Explorer categories (label + icon), aligned with the backend buckets.
const SEC_CATS: [string, string, LucideIcon][] = [
  ['secrets', 'Secrets', KeyRound], ['crypto', 'Crypto', Fingerprint],
  ['network', 'Network', Globe], ['storage', 'Storage', Boxes],
  ['components', 'Components', Boxes], ['permissions', 'Permissions', Cpu],
  ['certificates', 'Certificates', Fingerprint], ['native', 'Native', Cpu],
  ['authentication', 'Authentication', KeyRound], ['authorization', 'Authorization', KeyRound],
  ['ipc', 'IPC', Boxes],
]

function Badge({ badge }: { badge: GraphBadge | null }) {
  if (!badge) return null
  return (
    <span className="ws-ex-badges">
      {badge.sev && badge.sev !== 'info'
        ? <span className="ws-ex-dot" style={{ background: SEV_COLOR[badge.sev] || SEV_COLOR.info }} title={badge.sev} />
        : null}
      {badge.secret ? <KeyRound size={11} className="ws-ex-bi" {...{ title: 'Secret' }} /> : null}
      {badge.network ? <Globe size={11} className="ws-ex-bi" {...{ title: 'Network' }} /> : null}
      {badge.certificate ? <Fingerprint size={11} className="ws-ex-bi" {...{ title: 'Certificate' }} /> : null}
      {badge.component ? <Boxes size={11} className="ws-ex-bi" {...{ title: 'Component' }} /> : null}
    </span>
  )
}

function TreeNode({ node, depth, expanded, toggle, onOpen, overlay, filters, selected }: TreeProps) {
  if (!nodePasses(node, filters)) return null
  const badge = badgeForNode(node, overlay)
  const pad = { paddingLeft: 8 + depth * 14 }

  if (!node.dir) {
    const Icon = fileIcon(node.name)
    const isSel = selected === node.path
    return (
      <div className={`ws-ex-row ws-ex-file${isSel ? ' is-selected' : ''}`} style={pad}
        role="button" tabIndex={0} title={node.path}
        onClick={() => onOpen(node.path)}
        onKeyDown={e => { if (e.key === 'Enter') onOpen(node.path) }}>
        <Icon size={14} className="ws-ex-ficon" />
        <span className="ws-ex-name">{node.name}</span>
        <Badge badge={badge} />
        <ArrowUpRight size={11} className="ws-ex-open" />
      </div>
    )
  }

  const isOpen = expanded.has(node.path)
  return (
    <div className="ws-ex-group">
      <div className="ws-ex-row ws-ex-dir" style={pad} role="button" tabIndex={0}
        onClick={() => toggle(node.path)}
        onKeyDown={e => { if (e.key === 'Enter') toggle(node.path) }} title={node.path}>
        {isOpen ? <ChevronDown size={13} className="ws-ex-chev" /> : <ChevronRight size={13} className="ws-ex-chev" />}
        {isOpen ? <FolderOpen size={14} className="ws-ex-ficon" /> : <Folder size={14} className="ws-ex-ficon" />}
        <span className="ws-ex-name">{node.name}</span>
        <Badge badge={badge} />
      </div>
      {isOpen ? (
        <div className="ws-ex-children">
          {node.children!.map((c, i) => (
            <TreeNode key={c.path || i} node={c} depth={depth + 1} expanded={expanded}
              toggle={toggle} onOpen={onOpen} overlay={overlay} filters={filters} selected={selected} />
          ))}
        </div>
      ) : null}
    </div>
  )
}

export function SourceExplorerPanel({ results, scanId, onOpenCode, extensions, initialCategory }: { results: ScanResults; scanId: string; onOpenCode?: OpenCode; initialCategory?: string; extensions?: Record<string, (context: { scanId: string; results: ScanResults; selected: string | null }) => void> }) {
  const nav = useWorkspaceNav()
  const explorer = results.source_explorer || {}
  const securityIndex = explorer.security_index || {}
  const fileIndex = explorer.file_index || {}
  const overlay = useMemo(() => buildOverlay(fileIndex), [fileIndex])

  const [listing, setListing] = useState<{ scanId: string; files: string[]; status: 'loading' | 'ready' | 'error' | 'unavailable' | 'empty' }>({ scanId, files: [], status: 'loading' })
  const manifest = listing.scanId === scanId ? listing.files : []
  const manifestLoading = listing.scanId !== scanId || listing.status === 'loading'
  const [q, setQ] = useState('')
  // The ONE filter selection, shared by the Quick Filters row and the Security
  // Explorer pane. 'all' = no filter; 'findings' = any file with a finding; else a
  // security category. No second filtering system exists. `initialCategory` lets the
  // Security Explorer launcher open the tree pre-filtered (deep link); the analyst
  // can still change it freely afterward.
  const [activeCat, setActiveCat] = useState(initialCategory || 'all')
  const [selected, setSelected] = useState<string | null>(null)
  const storeKey = `ws_explorer_expanded_${scanId}`
  const [expanded, setExpanded] = useState<Set<string>>(() => {
    try { return new Set(JSON.parse(sessionStorage.getItem(storeKey) || '[]')) } catch { return new Set() }
  })

  // ── Fetch the file manifest once (lazy RENDER below handles large trees) ──────
  useEffect(() => {
    let cancelled = false
    setListing({ scanId, files: [], status: 'loading' })
    setSelected(null)
    try { setExpanded(new Set(JSON.parse(sessionStorage.getItem(`ws_explorer_expanded_${scanId}`) || '[]'))) } catch { setExpanded(new Set()) }
    apiFetch(`/api/scans/${scanId}/files`)
      .then(r => { if (!r.ok) throw new Error('File listing failed'); return r.json() })
      .then(d => {
        if (cancelled) return
        if (d.error) throw new Error('File listing failed')
        const files = d.available === false ? [] : flattenManifest(d.files || [])
        setListing({ scanId, files, status: d.available === false ? 'unavailable' : files.length ? 'ready' : 'empty' })
      })
      .catch(() => { if (!cancelled) setListing({ scanId, files: [], status: 'error' }) })
    return () => { cancelled = true }
  }, [scanId])

  // Fallback manifest from evidence paths when the listing endpoint is empty.
  const evidencePaths = useMemo(() => {
    const s = new Set<string>()
    for (const f of results.findings || []) { const p = f.file_path || f.full_path; if (p) s.add(p) }
    for (const sec of results.secrets || []) { if (sec.file_path) s.add(sec.file_path) }
    return [...s]
  }, [results])

  const paths = manifestLoading ? [] : manifest.length ? manifest : evidencePaths
  const listingMessage = listing.status === 'error' ? 'File listing failed for this scan.'
    : listing.status === 'unavailable' ? 'Source files are unavailable for this scan.' : 'File listing completed with no source files.'
  const tree = useMemo(() => buildTree(paths), [paths])
  const filtered = activeCat && activeCat !== 'all'
  const catSet = useMemo(
    () => filterPathSet(activeCat, { securityIndex, fileIndex }),
    [activeCat, securityIndex, fileIndex])

  const persist = useCallback((set: Set<string>) => {
    try { sessionStorage.setItem(storeKey, JSON.stringify([...set])) } catch { /* ignore */ }
  }, [storeKey])

  const toggle = useCallback((path: string) => {
    setExpanded(prev => {
      const next = new Set(prev)
      if (next.has(path)) next.delete(path)
      else next.add(path)
      persist(next)
      return next
    })
  }, [persist])

  const open = useCallback((path: string) => {
    setSelected(path)
    if (onOpenCode) onOpenCode(path, [])
    else nav.openSource(path, [])
  }, [onOpenCode, nav])

  // ── Auto-expand on search / category so matches are visible ───────────────────
  useEffect(() => {
    if (!q.trim() && (!activeCat || activeCat === 'all')) return
    setExpanded(prev => {
      const next = new Set(prev)
      const walk = (node: ModelNode) => {
        if (!node.dir) return
        if (nodePasses(node, { catSet, query: q })) next.add(node.path)
        ;(node.children || []).forEach(walk)
      }
      ;(tree.children || []).forEach(walk)
      return next.size === prev.size ? prev : next
    })
  }, [q, activeCat, tree, catSet])

  // ── Follow a finding "Open Source" jump: expand to + select the file ──────────
  const lastToken = useRef<number | null>(null)
  useEffect(() => {
    if (manifestLoading) return
    const t = nav.explorerTarget
    if (!t || t.token === lastToken.current) return
    lastToken.current = t.token
    const match = resolveManifestPath(t.path, paths) || t.path
    setSelected(match)
    setExpanded(prev => {
      const next = new Set(prev)
      ancestorsOf(match).forEach(a => next.add(a))
      persist(next)
      return next
    })
  }, [nav.explorerTarget, paths, persist, manifestLoading])

  const fileCount = paths.filter(p => !p.endsWith('/')).length
  const breadcrumb = selected ? normalizePath(selected).split('/') : []

  // RUN 28 / BUG 2: a category's count MUST equal the number of files that category will actually
  // list, or the pane shows e.g. "secrets 4" then "No files in the secrets category". Both now
  // derive from the SAME set — tree files whose normalized path is in the category — so a security
  // file that isn't in the browsable tree (e.g. a Android binary secret, which has no viewable source) is
  // counted only if it is listable. Guarantees count === list for every category.
  const normFilePaths = useMemo(() => paths.filter(p => !p.endsWith('/')).map(normalizePath), [paths])
  // Count tree files whose normalized path is in the given filter's set ('findings' or a security
  // category). Same set the tree list uses (filterPathSet), so count === list.
  const filterFileCount = useCallback((id: string) => {
    if (!id || id === 'all') return fileCount
    const cs = filterPathSet(id, { securityIndex, fileIndex })
    if (!cs) return 0
    return normFilePaths.reduce((n, np) => n + (cs.has(np) ? 1 : 0), 0)
  }, [securityIndex, fileIndex, normFilePaths, fileCount])

  // Count files that survive the active search/category filter, so we can show an
  // explicit "no matches" state instead of a silently-empty tree.
  const queryLc = q.trim().toLowerCase()
  const visibleFileCount = (queryLc || filtered)
    ? paths.filter(p => !p.endsWith('/')).filter(p => {
        const np = normalizePath(p)
        if (catSet && !catSet.has(np)) return false
        if (queryLc && !np.split('/').pop()!.toLowerCase().includes(queryLc)) return false
        return true
      }).length
    : fileCount

  return (
    <div className="ws-ex">
      <div className="ws-section__head">
        <h1>Source Explorer</h1>
        <span className="ws-muted">{fileCount} files{filtered ? ` · filtered: ${activeCat}` : ''}</span>
      </div>

      {/* Quick Filters — convenience shortcuts that drive the SAME security filter as
          the Security Explorer pane (no separate filtering system). */}
      <div className="ws-ex-quick" role="tablist" aria-label="Quick filters">
        {QUICK_FILTERS.filter(f => !f.future).map(f => {
          const count = filterFileCount(f.id)
          const disabled = f.future || (f.id !== 'all' && !count)
          const active = activeCat === f.id
          return (
            <button key={f.id} type="button" role="tab" aria-selected={active}
              disabled={disabled}
              title={f.future ? `${f.label} — coming soon` : f.label}
              className={`ws-ex-quick__btn${active ? ' is-active' : ''}${f.future ? ' is-future' : ''}`}
              onClick={() => !disabled && setActiveCat(f.id)}>
              {f.label}
              {!f.future && count ? <span className="ws-ex-quick__n">{count}</span> : null}
              {f.future ? <span className="ws-ex-quick__soon">soon</span> : null}
            </button>
          )
        })}
        {/* Future-ready extension seams (no implementation yet) — Bookmarks, Notes,
            Compare Scans, AI Review, Semgrep Results. Enabling one is flipping its
            registry status + wiring the matching `extensions` handler. */}
        <span className="ws-ex-quick__sep" aria-hidden="true" />
        {EXPLORER_EXTENSIONS.filter(ext => extensions?.[ext.id]).map(ext => {
          const handler = extensions && extensions[ext.id]
          const planned = !handler && ext.status === 'planned'
          return (
            <button key={ext.id} type="button" disabled={planned}
              title={planned ? `${ext.label} — coming soon` : ext.label}
              className={`ws-ex-quick__btn ws-ex-quick__ext${planned ? ' is-future' : ''}`}
              onClick={() => handler && handler({ scanId, results, selected })}>
              {ext.label}
              {planned ? <span className="ws-ex-quick__soon">soon</span> : null}
            </button>
          )
        })}
      </div>

      <div className="ws-ex-layout">
        {/* ── Security Explorer pane ── */}
        <aside className="ws-ex-security">
          <div className="ws-ex-security__title">Security Explorer</div>
          <button type="button" className={`ws-ex-cat${!filtered ? ' is-active' : ''}`}
            onClick={() => setActiveCat('all')}>
            <span className="ws-ex-cat__name">All files</span>
            <span className="ws-ex-cat__count">{fileCount}</span>
          </button>
          {SEC_CATS.map(([id, label, Icon]) => {
            const n = filterFileCount(id)
            return (
              <button key={id} type="button" disabled={!n}
                className={`ws-ex-cat${activeCat === id ? ' is-active' : ''}${!n ? ' is-empty' : ''}`}
                onClick={() => setActiveCat(activeCat === id ? 'all' : id)}>
                <Icon size={13} className="ws-ex-cat__icon" />
                <span className="ws-ex-cat__name">{label}</span>
                <span className="ws-ex-cat__count">{n}</span>
              </button>
            )
          })}
        </aside>

        {/* ── Tree pane ── */}
        <div className="ws-ex-main">
          <div className="ws-ex-toolbar">
            <Search size={14} className="ws-muted" />
            <input className="ws-input" placeholder="Search files (name, path)…" value={q}
              onChange={e => setQ(e.target.value)} />
            {selected ? (
              <div className="ws-ex-crumb" title={selected}>
                {breadcrumb.map((seg, i) => (
                  <span key={i} className="ws-ex-crumb__seg">{seg}{i < breadcrumb.length - 1 ? <ChevronRight size={11} /> : null}</span>
                ))}
              </div>
            ) : null}
          </div>

          {manifestLoading && !paths.length
            ? <div className="ws-ex-loading ws-muted" style={{ padding: '24px 4px', fontSize: 13 }}>Loading project files…</div> : null}
          {!manifestLoading && !paths.length ? <EmptyState title={listing.status === 'error' ? 'File listing failed' : listing.status === 'unavailable' ? 'Source unavailable' : 'No source files'} body={listingMessage} /> : null}
          {!manifestLoading && !manifest.length && paths.length > 0 ? <div className="ws-muted" role="status"><p>{listingMessage}</p><p>Showing evidence-referenced paths only, not the complete source listing.</p></div> : null}
          {paths.length > 0 && visibleFileCount === 0 ? (
            <EmptyState
              title="No files match"
              body={queryLc
                ? `No files match “${q.trim()}”${filtered ? ` in ${activeCat}` : ''}.`
                : `No files in the ${activeCat} category.`}
            />
          ) : null}

          {visibleFileCount > 0 ? (
            <div className="ws-ex-tree">
              {(tree.children || []).map((c, i) => (
                <TreeNode key={c.path || i} node={c} depth={0} expanded={expanded}
                  toggle={toggle} onOpen={open} overlay={overlay}
                  filters={{ catSet, query: q }} selected={selected} />
              ))}
            </div>
          ) : null}
          <p className="ws-muted" style={{ marginTop: 10, fontSize: 12 }}>
            Click a file to open it in the viewer (search within, jump between matches, copy).
            Finding evidence links auto-expand the tree and jump to the exact line.
          </p>
        </div>
      </div>
    </div>
  )
}

export default SourceExplorerPanel
