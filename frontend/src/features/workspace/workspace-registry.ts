export interface Panel { id: string; label: string; group: string; icon: string; status: string; count?: string; platforms?: string[]; labelByPlatform?: Record<string, string> }
// Analyst Workspace panel registry — the SINGLE declarative catalog of workspace
// panels (Phase 2.5.8 information-architecture pass).
//
// The shell (Workspace.tsx) derives BOTH its sidebar navigation and its section
// dispatch from this list, so a panel is added/renamed/regrouped by editing ONE
// entry here — no shell refactor. Every analysis surface lives here now (the old
// hardcoded "Deep Analysis" array in the shell was folded in), giving one place
// that owns the whole hierarchy.
//
// Groups follow the analyst workflow — Overview → Investigation → Static Analysis →
// Source → Reports → AI — so navigation reads top-to-bottom the way an
// engagement actually proceeds. GROUP_ORDER is the nav order.
//
// `icon` is a string key resolved to a lucide component by the shell (ICON_MAP), so
// this module stays free of React/JSX and is unit-testable under plain Node.
//
export const STATUS_READY = 'ready'

export const GROUP_ORDER = [
  'Overview', 'Investigation', 'Static Analysis', 'Source', 'Reports', 'AI',
]

export const PANELS: Panel[] = [
  // ── Overview — triage entry point ───────────────────────────────────────────
  { id: 'overview', label: 'Overview', group: 'Overview', icon: 'LayoutDashboard', status: STATUS_READY },
  { id: 'findings', label: 'Findings', group: 'Overview', icon: 'ShieldAlert', status: STATUS_READY, count: 'findings' },
  { id: 'chains', label: 'Attack Chains', group: 'Overview', icon: 'GitBranch', status: STATUS_READY, count: 'chains' },
  { id: 'attackgraph', label: 'Attack Graph', group: 'Overview', icon: 'Network', status: STATUS_READY },

  // ── Investigation — drill into concrete evidence ────────────────────────────
  { id: 'secrets', label: 'Secrets', group: 'Investigation', icon: 'KeyRound', status: STATUS_READY, count: 'secrets' },
  { id: 'network', label: 'Network', group: 'Investigation', icon: 'Network', status: STATUS_READY },
  { id: 'permissions', label: 'Permissions', group: 'Investigation', icon: 'Lock', status: STATUS_READY },
  { id: 'certificate', label: 'Certificates', group: 'Investigation', icon: 'Fingerprint', status: STATUS_READY },
  { id: 'components', label: 'Application Components', group: 'Investigation', icon: 'Boxes', status: STATUS_READY },
  { id: 'androidapis', label: 'Android APIs', group: 'Investigation', icon: 'Code2', status: STATUS_READY },
  { id: 'manifest', label: 'Manifest',
    group: 'Investigation', icon: 'ScrollText', status: STATUS_READY },
  { id: 'malware', label: 'App Protections & Malware', group: 'Investigation', icon: 'Bug', status: STATUS_READY },
  { id: 'binary', label: 'Native Libraries', group: 'Investigation', icon: 'Cpu', status: STATUS_READY },
  { id: 'strings', label: 'Strings', group: 'Investigation', icon: 'Text',
    status: STATUS_READY },
  { id: 'dynamic', label: 'Guided Activity Test', group: 'Investigation', icon: 'Workflow', status: STATUS_READY },

  // ── Static Analysis — derived posture & coverage ────────────────────────────
  { id: 'masvs', label: 'MASVS Coverage', group: 'Static Analysis', icon: 'ShieldCheck', status: STATUS_READY, count: 'masvs' },
  { id: 'androidsec', label: 'Android Security', group: 'Static Analysis', icon: 'ShieldHalf', status: STATUS_READY },
  { id: 'taint', label: 'Data Flow Analysis', group: 'Static Analysis', icon: 'Workflow', status: STATUS_READY },
  { id: 'compare', label: 'Scan Compare', group: 'Static Analysis', icon: 'GitCompare', status: STATUS_READY },

  // ── Source — code exploration (Java/Smali are modes inside Source Explorer) ──
  { id: 'codebrowser', label: 'Source Explorer', group: 'Source', icon: 'FolderTree', status: STATUS_READY },
  { id: 'files', label: 'Project Files', group: 'Source', icon: 'FileCode2', status: STATUS_READY, count: 'files' },

  // ── Reports — audience-specific output ──────────────────────────────────────
  { id: 'ciso', label: 'CISO Summary', group: 'Reports', icon: 'Briefcase', status: STATUS_READY },
  { id: 'developer', label: 'Developer Report', group: 'Reports', icon: 'Wrench', status: STATUS_READY, count: 'developer' },
  { id: 'exports', label: 'Reports & Export', group: 'Reports', icon: 'Download', status: STATUS_READY },

  // ── AI — assistance surfaces (distinct: conversational vs one-shot actions) ──
  { id: 'askai', label: 'AI Assistant', group: 'AI', icon: 'MessageSquare', status: STATUS_READY },
  { id: 'ai', label: 'AI Actions', group: 'AI', icon: 'Sparkles', status: STATUS_READY },
]

const _byId = Object.fromEntries(PANELS.map(p => [p.id, p]))

export function getPanel(id: string) { return _byId[id] || null }
export function readyPanels() { return PANELS.filter(p => p.status === STATUS_READY) }
export function isReady(id: string) { return _byId[id]?.status === STATUS_READY }

// Nav groups in GROUP_ORDER; empty groups are dropped.
// A panel's label for the platform under analysis. Falls back to the default label, so
// any platform without an override (i.e. Android) renders exactly as before.
export function panelLabel(panel: Panel | null, platform: string) {
  if (!panel) return ''
  return (panel.labelByPlatform && panel.labelByPlatform[platform]) || panel.label
}

// A panel with a `platforms` list only appears for those platforms. Panels without one are
// platform-neutral and appear everywhere, so Android's nav is unchanged.
export function panelAppliesTo(panel: Panel, platform: string) {
  if (!panel.platforms) return true
  if (!platform) return true          // unknown platform: show everything rather than hide
  return panel.platforms.includes(platform)
}

export function navGroups({ platform = '' } = {}) {
  const groups = GROUP_ORDER.map(label => ({
    label,
    items: PANELS.filter(p => p.group === label)
      .filter(p => panelAppliesTo(p, platform))
      .map(p => ({ ...p, label: panelLabel(p, platform) })),
  })).filter(g => g.items.length)
  return groups
}

