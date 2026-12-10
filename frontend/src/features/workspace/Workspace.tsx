import type { KeyboardEvent as ReactKeyboardEvent } from 'react'
import type { LucideIcon } from 'lucide-react'
import type { ScanResults } from '../../api/results'
import type { Finding } from '../../api/findings'
import type { AuthUser } from '../../api/auth'
import type { OpenCode } from '../../api/source'
import type { WorkspaceActions } from '../../api/workspace'
import type { CollabClient } from '../../lib/collab'
interface SearchItem { text: string; icon: LucideIcon; go: string; finding?: Finding }
interface SearchGroup { group: string; items: SearchItem[] }
interface WorkspaceProps { results: ScanResults; scanId: string; onOpenCode: OpenCode; actions: WorkspaceActions }
// Analyst Workspace shell (Phase 1.99 — Analyst Workstation foundation).
//
// The shell is now DATA-DRIVEN: navigation and section dispatch derive from the
// panel registry (workspace-registry.ts), and all navigation flows through the
// workspace context (workspace-context.tsx). Each panel has a registry entry and renderer.
import { useEffect, useMemo, useRef, useState } from 'react'
import { useParams, useSearchParams } from 'react-router-dom'
import {
  LayoutDashboard, ShieldAlert, GitBranch, KeyRound, ShieldCheck, FileCode2,
  Download, Search, ChevronLeft, Command, ScrollText, Network, Fingerprint,
  Boxes, Cpu, Bug, GitCompare, Sparkles, FolderTree, Lock, ShieldHalf, Workflow,
  Briefcase, Wrench, MessageSquare, Binary, Menu, X, Code2, Text,
} from 'lucide-react'
import { whiteMark as aegisIcon } from '../../assets/brandLogos'
import {
  OverviewPanel, FindingsPanel, FindingDrawer, ChainsPanel, SecretsPanel,
  MasvsPanel, FilesPanel, ExportsPanel,
} from './finding-panels.tsx'
import {
  CertificatePanel, NetworkPanel, ManifestPanel, ComponentsPanel, AndroidApiPanel,
  MalwarePanel, ComparePanel, AiAssistantPanel,
  PermissionsPanel, AndroidPosturePanel, TaintFlowPanel,
  CisoSummaryPanel, DeveloperGuidePanel, AskAiPanel, StringsPanel, BinaryPanel } from './analysis-panels.tsx'
import { SourceExplorerPanel } from './SourceExplorer.tsx'
import DynamicPanel from './DynamicPanel'
import AttackGraphPanel from './AttackGraphPanel.tsx'
import { findingPath, useEscape } from './ui.tsx'
import { useCollab, canManage, SHARE_MODES } from '../../lib/collab.ts'
import { navGroups } from './workspace-registry.ts'
import { urlToWorkspaceSection } from './workspace-sections.ts'
import { WorkspaceProvider, useWorkspaceNav } from './workspace-context.tsx'

// Registry icon-name → lucide component (keeps the registry React-free/testable).
const ICON_MAP: Record<string, LucideIcon> = {
  LayoutDashboard, ShieldAlert, GitBranch, KeyRound, ShieldCheck, FileCode2,
  Download, ScrollText, Network, Fingerprint, Boxes, Cpu, Bug, GitCompare,
  Sparkles, FolderTree, Lock, ShieldHalf, Workflow, Briefcase, Wrench,
  MessageSquare, Binary, Code2, Text,
}
const iconFor = (name: string) => ICON_MAP[name] || ShieldAlert

// Build the sidebar groups straight from the registry (single source of truth —
// Phase 2.5.8 folded the old hardcoded Deep Analysis list into the registry, so the
// whole workflow hierarchy lives in workspace-registry.ts).
function useNavGroups(platform?: string) {
  return useMemo(() => navGroups({ platform }).map(g => ({
    label: g.label,
    items: g.items.map(p => ({ id: p.id, label: p.label, icon: iconFor(p.icon),
      count: p.count })),
  })), [platform])
}

function ShareControl({ collab }: { collab: CollabClient }) {
  const mode = collab.collab.share?.share_mode || 'team'
  if (!canManage()) {
    return <span className="ws-pill ws-pill--ok" title="Workspace visibility" style={{ textTransform: 'none' }}>● {mode}</span>
  }
  return (
    <select className="ws-input" style={{ width: 'auto', padding: '4px 8px' }} value={mode}
      title="Changing audience selects separate collaboration history; private notes are not transferred." aria-label="Workspace visibility" onChange={e => collab.setShare(e.target.value)}>
      {SHARE_MODES.map(m => <option key={m.id} value={m.id}>{m.label}</option>)}
    </select>
  )
}

// ── Global search palette ──────────────────────────────────────────────────
function SearchPalette({ index, onClose, onPick }: { index: SearchGroup[]; onClose: () => void; onPick: (item: SearchItem) => void }) {
  const [q, setQ] = useState('')
  const inputRef = useRef<HTMLInputElement>(null)
  useEscape(onClose)
  useEffect(() => { inputRef.current?.focus() }, [])

  const groups = useMemo(() => {
    const ql = q.trim().toLowerCase()
    if (!ql) return index.slice(0, 7)
    return index.map(g => ({
      ...g, items: g.items.filter(it => it.text.toLowerCase().includes(ql)).slice(0, 6),
    })).filter(g => g.items.length)
  }, [q, index])

  return (
    <div className="ws-palette-backdrop" onClick={onClose}>
      <div className="ws-palette" onClick={e => e.stopPropagation()}>
        <input ref={inputRef} className="ws-palette__input" placeholder="Search findings, files, packages, secrets, MASVS, chains…"
          value={q} onChange={e => setQ(e.target.value)} />
        <div className="ws-palette__results">
          {groups.length ? groups.map(g => (
            <div key={g.group}>
              <div className="ws-palette__group">{g.group}</div>
              {g.items.map((it, i) => (
                <div key={i} className="ws-palette__item" onClick={() => { onPick(it); onClose() }}>
                  <it.icon size={15} className="ws-muted" />
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{it.text}</span>
                  <span className="ws-mono">{g.group}</span>
                </div>
              ))}
            </div>
          )) : <div className="ws-palette__empty">No matches for “{q}”.</div>}
        </div>
      </div>
    </div>
  )
}

// ── Shell (consumes the workspace context) ───────────────────────────────────
function WorkspaceShell({ results, scanId, actions, deepLink }: Omit<WorkspaceProps, 'onOpenCode'> & { deepLink?: { category?: string; detectionSource?: string } }) {
  const nav = useWorkspaceNav()
  const { section, finding } = nav
  const onOpenCode = nav._onOpenCode!
  const [searchOpen, setSearchOpen] = useState(false)
  const [navigationOpen, setNavigationOpen] = useState(false)
  const scrollRef = useRef<HTMLDivElement>(null)
  const navigationRef = useRef<HTMLElement>(null)
  const sidebarRef = useRef<HTMLElement>(null)
  const collab = useCollab(scanId)
  const groups = useNavGroups(results.platform)
  useEffect(() => {
    navigationRef.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: 'nearest' })
  }, [section, navigationOpen])
  useEffect(() => {
    if (!navigationOpen) return
    const previous = document.activeElement as HTMLElement | null
    sidebarRef.current?.querySelector<HTMLButtonElement>('.ws-nav-close')?.focus()
    return () => previous?.focus()
  }, [navigationOpen])
  const navigationKeys = (event: ReactKeyboardEvent<HTMLElement>) => {
    if (!navigationOpen || event.key !== 'Tab') return
    const buttons = [...event.currentTarget.querySelectorAll('button')]
    const first = buttons[0], last = buttons.at(-1)
    if ((event.shiftKey && document.activeElement === first) || (!event.shiftKey && document.activeElement === last)) {
      event.preventDefault()
      const target = event.shiftKey ? last : first
      target!.focus()
    }
  }

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setSearchOpen(true) }
      if (e.key === 'Escape') setNavigationOpen(false)
    }
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [])

  const goSection = (id: string) => { nav.openSection(id); setNavigationOpen(false); scrollRef.current?.scrollTo({ top: 0 }) }

  const counts = useMemo<Record<string, number>>(() => {
    const findings = results.findings || []
    return {
      findings: findings.length,
      chains: (results.cloud_attack_paths || []).length + findings.filter(f => f.is_attack_chain).length,
      secrets: (results.secrets || []).length,
      masvs: (results.masvs_coverage || []).length,
      files: new Set(findings.map(findingPath).filter(Boolean)).size,
      developer: (results.developer_summary?.groups || []).length,
    }
  }, [results])

  const searchIndex = useMemo(() => {
    const findings = results.findings || []
    const idx: SearchGroup[] = []
    if (findings.length) idx.push({ group: 'Findings', items: findings.slice(0, 200).map(f => ({ text: (f.title || f.name)!, icon: ShieldAlert, go: 'findings', finding: f })) })
    const files = [...new Set(findings.map(findingPath).filter(Boolean))]
    if (files.length) idx.push({ group: 'Files', items: files.map(p => ({ text: p!, icon: FileCode2, go: 'files' })) })
    const pkgs = [...new Set(findings.map(f => f.owner_package).filter(Boolean))]
    if (pkgs.length) idx.push({ group: 'Packages', items: pkgs.map(p => ({ text: p!, icon: FileCode2, go: 'findings' })) })
    const secrets = results.secrets || []
    if (secrets.length) idx.push({ group: 'Secrets', items: secrets.map(s => ({ text: (s.name || s.type || s.provider)!, icon: KeyRound, go: 'secrets' })) })
    const masvs = results.masvs_coverage || []
    if (masvs.length) idx.push({ group: 'MASVS', items: masvs.map(m => ({ text: `${m.category} — ${m.maturity}`, icon: ShieldCheck, go: 'masvs' })) })
    const chains = results.cloud_attack_paths || []
    if (chains.length) idx.push({ group: 'Chains', items: chains.map(c => ({ text: c.title!, icon: GitBranch, go: 'chains' })) })
    return idx
  }, [results])

  const onPick = (it: SearchItem) => {
    if (it.go) goSection(it.go)
    if (it.finding) setTimeout(() => nav.openFinding(it.finding!), 60)
  }

  // Section dispatch.
  const renderPanel = () => {
    switch (section) {
      case 'overview': return <OverviewPanel results={results} onOpenSection={goSection} onOpenFinding={nav.openFinding} onOpenCode={onOpenCode} />
      case 'findings': return <FindingsPanel results={results} onOpenFinding={nav.openFinding} onOpenCode={onOpenCode} collab={collab} initialDetectionSource={deepLink?.detectionSource} />
      case 'chains': return <ChainsPanel results={results} onOpenCode={onOpenCode} />
      case 'attackgraph': return <AttackGraphPanel results={results} onOpenCode={onOpenCode} />
      case 'secrets': return <SecretsPanel results={results} onOpenCode={onOpenCode} />
      case 'masvs': return <MasvsPanel results={results} />
      case 'askai': return <AskAiPanel results={results} scanId={scanId} />
      case 'ciso': return <CisoSummaryPanel results={results} onOpenSection={goSection} />
      case 'developer': return <DeveloperGuidePanel results={results} onOpenCode={onOpenCode} onOpenSection={goSection} />
      case 'files': return <FilesPanel results={results} onOpenCode={onOpenCode} />
      case 'exports': return <ExportsPanel actions={actions} results={results} />
      case 'manifest': return <ManifestPanel results={results} onOpenCode={onOpenCode} />
      case 'binary': return <BinaryPanel results={results} onOpenCode={onOpenCode} />
      case 'strings': return <StringsPanel results={results} onOpenCode={onOpenCode} />
      case 'permissions': return <PermissionsPanel results={results} onOpenCode={onOpenCode} />
      case 'network': return <NetworkPanel results={results} onOpenCode={onOpenCode} onOpenFinding={nav.openFinding} />
      case 'certificate': return <CertificatePanel results={results} onOpenCode={onOpenCode} />
      case 'androidsec': return <AndroidPosturePanel results={results} onOpenCode={onOpenCode} onOpenFinding={nav.openFinding} onOpenSection={goSection} />
      case 'components': return <ComponentsPanel results={results} onOpenCode={onOpenCode} />
      case 'androidapis': return <AndroidApiPanel results={results} onOpenCode={onOpenCode} />
      case 'taint': return <TaintFlowPanel results={results} onOpenCode={onOpenCode} />
      case 'dynamic': return <DynamicPanel results={results} />
      case 'malware': return <MalwarePanel results={results} onOpenCode={onOpenCode} />
      case 'codebrowser': return <SourceExplorerPanel results={results} scanId={scanId} onOpenCode={onOpenCode} initialCategory={deepLink?.category} />
      case 'compare': return <ComparePanel results={results} />
      case 'ai': return <AiAssistantPanel results={results} />
      default: return <OverviewPanel results={results} />
    }
  }

  const allItems = groups.flatMap(g => g.items)
  const active = allItems.find(s => s.id === section) || allItems[0]

  return (
    <div className={`ws${navigationOpen ? ' ws--navigation-open' : ''}`}>
      <div className="ws-shell">
        {navigationOpen ? <button type="button" className="ws-nav-backdrop" aria-label="Close navigation" onClick={() => setNavigationOpen(false)} /> : null}
        <aside className="ws-sidebar" id="workspace-navigation" ref={sidebarRef} onKeyDown={navigationKeys}>
          <button type="button" className="ws-sidebar__brand" onClick={actions.onHome} title="Aegis Droid home" aria-label="Aegis Droid home">
            <img src={aegisIcon} alt="" />
            <div><b>AEGIS</b><span>DROID / ANALYST WORKSPACE</span></div>
          </button>
          {navigationOpen ? <button type="button" className="ws-btn ws-nav-close" aria-label="Close navigation menu" onClick={() => setNavigationOpen(false)}><X size={18} /></button> : null}
          <div className="ws-sidebar__project"><span>ANDROID ASSESSMENT</span><strong>{results.app_name || 'Security Analysis'}</strong></div>
          <nav className="ws-nav" aria-label="Scan workspace" ref={navigationRef}>
            {groups.map(group => (
              <div key={group.label} className="ws-nav__group">
                <div className="ws-nav__grouplabel">{group.label}</div>
                {group.items.map(s => {
                  const Icon = s.icon
                  const n = counts[s.count || s.id]
                  return (
                    <button key={s.id} type="button"
                      className={`ws-nav__item${s.id === section ? ' is-active' : ''}`}
                      aria-current={s.id === section ? 'page' : undefined}
                      onClick={() => goSection(s.id)}>
                      <Icon size={18} strokeWidth={1.7} />
                      <span className="ws-nav__label">{s.label}</span>
                      {n ? <span className="ws-nav__count">{n}</span> : null}
                    </button>
                  )
                })}
              </div>
            ))}
          </nav>
          <div className="ws-sidebar__foot"><span>Evidence-driven assessment</span><small>{(actions.user as AuthUser | undefined)?.username || 'Local workspace'}</small></div>
        </aside>

        <div className="ws-main">
          <header className="ws-topbar">
            <button type="button" className="ws-btn ws-navigation-toggle" aria-label={navigationOpen ? 'Close workspace navigation' : 'Open workspace navigation'} aria-expanded={navigationOpen} aria-controls="workspace-navigation" onClick={() => setNavigationOpen(!navigationOpen)}>{navigationOpen ? <X size={19} /> : <Menu size={19} />}</button>
            <button type="button" className="ws-btn" onClick={actions.onHome} title="Back home"><ChevronLeft size={15} /> Home</button>
            <div className="ws-topbar__title">{active?.label}</div>
            <div className="ws-topbar__spacer" />
            <button type="button" className="ws-search-trigger" onClick={() => setSearchOpen(true)}>
              <Search size={14} /> Search workspace
              <kbd><Command size={10} style={{ verticalAlign: '-1px' }} />K</kbd>
            </button>
            <ShareControl collab={collab} />
            <button type="button" className="ws-btn ws-btn--primary" onClick={actions.onExport}><Download size={14} /> Export</button>
            {actions.user ? <button type="button" className="ws-btn" onClick={actions.onSignOut} title="Logout">Logout</button> : null}
          </header>

          {/* Layout regions: a primary region today; the secondary region is reserved
              (CSS-ready, collapsed) for the docked Source Explorer / side-by-side
              comparison panes the roadmap will mount — see EVIDENCE_UI_WORKSPACE.md. */}
          <div className="ws-content" ref={scrollRef}>
            <div className="ws-workspace">
              <section className="ws-region ws-region--primary">{renderPanel()}</section>
            </div>
          </div>
        </div>
      </div>

      {finding ? <FindingDrawer finding={finding} onClose={nav.closeFinding} onOpenCode={onOpenCode} collab={collab} /> : null}
      {searchOpen ? <SearchPalette index={searchIndex} onClose={() => setSearchOpen(false)} onPick={onPick} /> : null}
    </div>
  )
}

export default function Workspace({ results, scanId, onOpenCode, actions }: WorkspaceProps) {
  // The route is the single source of truth for the section to open on mount, so a
  // launcher deep link (e.g. Source Explorer → /scans/:id/codebrowser) lands on the
  // right panel instead of always Overview. Optional query params pre-seed the
  // destination panel's filters: ?cat= (Source Explorer category) and ?src= (Findings
  // detection source, used by the Semgrep launcher).
  const { sectionId } = useParams()
  const [searchParams] = useSearchParams()
  const initialSection = urlToWorkspaceSection(sectionId)
  const deepLink = {
    category: searchParams.get('cat') || undefined,
    detectionSource: searchParams.get('src') || undefined,
  }

  return (
    <WorkspaceProvider onOpenCode={onOpenCode} initialSection={initialSection}>
      <WorkspaceShell results={results} scanId={scanId} actions={actions} deepLink={deepLink} />
    </WorkspaceProvider>
  )
}
