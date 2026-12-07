import { useState, type ReactNode } from 'react'
import { FileCode2, Info, ChevronRight, type LucideIcon } from 'lucide-react'
import type { OpenCode } from '../../api/source'

// Unmount closed detail bodies; bound lists before creating their DOM rows.
export function Disclosure({ title, children, icon: Icon = Info }: { title: string; children: () => ReactNode; icon?: LucideIcon }) {
  const [open, setOpen] = useState(false)
  return <details className="ws-block ws-research-details" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary><Icon size={16} aria-hidden="true" /><span>{title}</span><ChevronRight className="ws-research-chevron" size={16} aria-hidden="true" /></summary>{open ? <div className="ws-research-body">{children()}</div> : null}
  </details>
}

export function MoreRows<T>({ rows, render }: { rows: T[]; render: (row: T, index: number) => ReactNode }) {
  const [limit, setLimit] = useState(30)
  return <>{rows.slice(0, limit).map(render)}{rows.length > limit ? <button type="button" className="ws-btn ws-btn--sm" onClick={() => setLimit(n => n + 30)}>Show more ({limit} of {rows.length})</button> : null}</>
}

export function Fields({ rows }: { rows: [string, ReactNode][] }) {
  return <dl className="ws-kv ws-research-fields">{rows.filter(([, v]) => v != null && v !== '').map(([label, value]) => <div className="ws-kv__row" key={label}><dt>{label}</dt><dd style={{ overflowWrap: 'anywhere' }}>{value}</dd></div>)}</dl>
}

export function sourcePath(value?: string | null) {
  const path = (value || '').replaceAll('\\', '/')
  return !/^(?:[\w-]+:|\/)/.test(path) && !path.split('/').includes('..') && /\.(?:java|kt|kts|smali|xml|json|js|jsx|ts|tsx|html|txt|yaml|yml|toml|properties|gradle|so|dex|bin|plist|m|mm|h|c|cpp|swift|dart)$/i.test(path) ? path : ''
}
export function SourceReference({ file, line, snippet, onOpenCode }: { file?: string | null; line?: number | null; snippet?: string; onOpenCode?: OpenCode | null }) {
  const path = sourcePath(file)
  const exact = Number.isInteger(line) && Number(line) > 0
  return path && onOpenCode ? <button type="button" className="ws-btn ws-btn--sm ws-source-reference" title={path} onClick={() => onOpenCode(path, exact ? [line!] : [], { snippet, source: 'Retained source evidence', approximate: !exact })}><FileCode2 size={15} aria-hidden="true" /><span>{path}{exact ? `:${line}` : ''}</span></button>
    : <span className="ws-muted ws-mono">{file || 'Source location not recorded'}{line && exact ? `:${line}` : ''}{file && !path ? ' · symbolic/unresolved reference' : ''}</span>
}

export function safeExternal(value?: string) {
  try { const u = new URL(value || ''); return ['https:', 'http:'].includes(u.protocol) ? u.href : undefined } catch { return undefined }
}
