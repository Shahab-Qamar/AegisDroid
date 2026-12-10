import type { MouseEvent } from 'react'
import type { ScanResults } from '../../api/results'
import type { LegacyHistoryEntry, ScanPayload, Score } from '../../lib/scan-data.ts'
import { useEffect, useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import {
  ArrowRight,
  ChevronLeft,
  Clock3,
  FileScan,
  Trash2,
  UploadCloud,
  X,
  ScanLine,
  Check,
  Copy,
} from 'lucide-react'
import EngineeringWorkspace from '../../components/EngineeringWorkspace'
import './progress.css'
import ScanActivity from '../../components/ScanActivity'
import SeverityBadge from '../../components/SeverityBadge.tsx'
import { whiteMark as aegisIcon } from '../../assets/brandLogos'
import { ENGINEERING_MODULES, isModuleAvailable } from '../../lib/engineering-modules'
import {
  DEFAULT_STAGE,
  getPlatformCode,
  getPlatformLabel,
  getStageMeta,
  loadLocalHistory,
  looksLikeResults,
  normalizeHistoryEntry,
  readJsonResponse,
  relativeTimestamp,
  saveScanSnapshot,
} from '../../lib/scan-data.ts'
import { apiFetch, clearAuth, getToken, getUser, isAdmin } from '../../lib/auth'

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))

// Premium scan experience (Phase 11.9866). ONE stable activity line per real
// backend stage — no rapid cosmetic text shuffling. The line changes only when
// the pipeline actually advances, so it reads as honest progress.
const STAGE_ACTIVITY: Record<string, { title: string; sub: string }> = {
  queued:      { title: 'Queued for analysis', sub: 'Waiting for an available worker' },
  preparing:   { title: 'Preparing package', sub: 'Unpacking and validating the archive' },
  decompiling: { title: 'Decompiling sources', sub: 'Running JADX and apktool' },
  analyzing:   { title: 'Analyzing application', sub: 'Scanning code, secrets, and attack chains' },
  finalizing:  { title: 'Finalizing report', sub: 'Scoring findings and building the report' },
  completed:   { title: 'Analysis complete', sub: 'Opening your workspace' },
}
// Real backend stage order (from scan-data.ts SCAN_STAGES).
const REAL_STAGE_ORDER = ['queued', 'preparing', 'decompiling', 'analyzing', 'finalizing', 'completed']
// Visual timeline → index into REAL_STAGE_ORDER at which the step lights up.
const SCAN_TIMELINE = [
  { label: 'Queued', at: 0 },
  { label: 'Prepare', at: 1 },
  { label: 'Decompile', at: 2 },
  { label: 'Analyze', at: 3 },
  { label: 'Correlate', at: 3 },
  { label: 'Finalize', at: 4 },
]

/**
 * Read a fetch Response body as a Server-Sent Events stream.
 * Calls onEvent(parsedData) for each "data: ..." line.
 * Returns when the stream closes or status reaches completed/failed.
 * Throws on network/parse errors.
 */
async function readSSEStream(response: Response, onEvent: (frame: ScanPayload) => boolean) {
  const reader = response.body!.getReader()
  const decoder = new TextDecoder()
  let buf = ''

  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break

      buf += decoder.decode(value, { stream: true })
      const lines = buf.split('\n')
      buf = lines.pop()! // keep any incomplete trailing line

      for (const line of lines) {
        if (!line.startsWith('data: ')) continue
        try {
          const data = JSON.parse(line.slice(6))
          const stop = onEvent(data)
          if (stop) return
        } catch {
          // malformed frame — skip
        }
      }
    }
  } finally {
    reader.cancel().catch(() => {})
  }
}

function rowSeverity(entry: LegacyHistoryEntry) {
  if ((entry.ss?.critical || 0) > 0) return 'critical'
  if ((entry.ss?.high || 0) > 0) return 'high'
  if ((entry.ss?.medium || 0) > 0) return 'medium'
  if ((entry.ss?.low || 0) > 0) return 'low'
  return 'info'
}

function ScanId({ id }: { id: string }) {
  const [result, setResult] = useState('')
  async function copy() {
    try {
      await navigator.clipboard.writeText(id)
      setResult('Copied')
    } catch {
      setResult(id)
    }
  }
  return <button type="button" className="scan-copy" title={id} aria-label="Copy scan ID" onClick={copy}>
    <span aria-live="polite">{result || id.slice(0, 8)}</span><Copy size={14} />
  </button>
}

export default function ScanApp({ embedded = false }: { embedded?: boolean }) {
  const navigate = useNavigate()
  const { moduleId } = useParams()
  const inputRef = useRef<HTMLInputElement>(null)
  const uploadCardRef = useRef<HTMLDivElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [useSemgrep, setUseSemgrep] = useState(true)
  const [dragging, setDragging] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [progress, setProgress] = useState(0)
  const [, setStatusMessage] = useState(DEFAULT_STAGE.label)
  const [activeStage, setActiveStage] = useState(DEFAULT_STAGE.id)
  const [activeScanId, setActiveScanId] = useState('')
  const [streaming, setStreaming] = useState(false)
  const [history, setHistory] = useState<LegacyHistoryEntry[]>([])
  const [activityFrame, setActivityFrame] = useState<ScanPayload | null>(null)

  // The capability the user picked on the Workspace launcher. Drives the upload
  // card's accept filter + hint; the scan workflow itself is platform-agnostic.
  // Only upload modules (those with an `accept` filter) pre-select; investigation
  // modules navigate into a scan instead and never reach this page.
  const selectedModule = ENGINEERING_MODULES.find(
    m => m.id === moduleId && isModuleAvailable(m) && m.accept,
  ) || null

  useEffect(() => {
    if (embedded) return
    apiFetch('/api/scans?limit=8')
      .then(response => (response.ok ? response.json() : null))
      .then(payload => {
        if (payload?.scans?.length) {
          setHistory(payload.scans.map(normalizeHistoryEntry))
          return
        }
        setHistory(loadLocalHistory())
      })
      .catch(() => setHistory(loadLocalHistory()))
  }, [embedded])

  const pickFile = (nextFile?: File | null) => {
    if (!nextFile) return
    const lower = nextFile.name.toLowerCase()

    if (!lower.endsWith('.apk')) {
      setError('Only Android APK files are supported.')
      return
    }

    setFile(nextFile)
    setError('')
  }

  const applyStatusFrame = (data: ScanPayload | null, scanId: string) => {
    setActivityFrame(data)
    const nextStage = data?.stage || DEFAULT_STAGE.id
    setActiveScanId(scanId)
    setActiveStage(nextStage)
    let msg = data?.message || getStageMeta(nextStage).label
    if (data?.queue_position && nextStage === 'queued') {
      msg = `Queued — position ${data.queue_position} of ${data.queue_position}`
    }
    setStatusMessage(msg)
    setProgress(typeof data?.progress === 'number' ? data.progress : 0)
  }

  // Fallback: poll /status with exponential backoff (used when SSE stream fails).
  // Scans average 2–10 min; hammering /status every 1.2 s is wasteful and, on
  // transient 5xx, also risks a tight retry loop. Backoff: 1.2s → 2s → 3s →
  // 5s → 8s, capped at 8s. Consecutive server errors double the wait up to 30s.
  const pollScan = async (scanId: string) => {
    const baseSchedule = [1200, 2000, 3000, 5000, 8000]
    let tick = 0
    let consecutiveErrors = 0
    for (;;) {
      const response = await apiFetch(`/api/scans/${scanId}/status`, { cache: 'no-store' })
      const { data, text } = await readJsonResponse(response)
      if (response.aegisServerError || (!response.ok && response.status >= 500)) {
        // Transient 5xx / network: back off harder instead of giving up.
        consecutiveErrors += 1
        if (consecutiveErrors >= 10) {
          throw new Error('Status check failing repeatedly — is the backend reachable?')
        }
        await sleep(Math.min(30000, 2000 * Math.pow(2, consecutiveErrors - 1)))
        continue
      }
      if (!response.ok) throw new Error(data?.detail || text || `Status check failed (${response.status})`)
      consecutiveErrors = 0

      applyStatusFrame(data, scanId)

      if (data?.status === 'completed') return data?.result
      if (data?.status === 'failed') throw new Error(data?.detail || data?.message || 'Scan failed during analysis.')

      await sleep(baseSchedule[Math.min(tick, baseSchedule.length - 1)])
      tick += 1
    }
  }

  // Primary: stream /stream via SSE-over-fetch (supports auth header)
  const streamScan = async (scanId: string) => {
    let streamResponse
    try {
      streamResponse = await apiFetch(`/api/scans/${scanId}/stream`, { cache: 'no-store' })
      if (!streamResponse.ok || !streamResponse.body) throw new Error('stream unavailable')
    } catch {
      // Server doesn't support SSE or network hiccup — fall back to polling
      return pollScan(scanId)
    }

    setStreaming(true)

    return new Promise<ScanResults | null | undefined>((resolve, reject) => {
      let settled = false
      const settle = <T,>(fn: (value: T) => void, value: T) => {
        if (settled) return
        settled = true
        setStreaming(false)
        fn(value)
      }

      readSSEStream(streamResponse, data => {
        applyStatusFrame(data, scanId)

        if (data?.status === 'completed') {
          // Full results come from a separate fetch to avoid streaming the whole blob
          apiFetch(`/api/scans/${scanId}`, { cache: 'no-store' })
            .then(r => r.ok ? r.json() : null)
            .then(fullResults => settle(resolve, fullResults || data?.result || null))
            .catch(() => settle(resolve, data?.result || null))
          return true // signal readSSEStream to stop
        }
        if (data?.status === 'failed') {
          settle(reject, new Error(data?.detail || data?.message || 'Scan failed during analysis.'))
          return true
        }
        if (data?.status === 'timeout' || data?.status === 'not_found') {
          // SSE hit server-side 6-minute cap but the scan is usually still
          // running — fall back to polling rather than giving up.
          if (!settled) {
            pollScan(scanId).then(v => settle(resolve, v)).catch(err => settle(reject, err))
          }
          return true
        }
        return false // continue reading
      }).then(() => {
        // Stream closed cleanly (server EOF / idle timeout) without a terminal
        // event. The scan may still be running — poll /status until it finishes.
        if (!settled) {
          pollScan(scanId).then(v => settle(resolve, v)).catch(err => settle(reject, err))
        }
      }).catch(() => {
        // Stream read error — try polling as final fallback
        if (!settled) {
          pollScan(scanId).then(v => settle(resolve, v)).catch(err => settle(reject, err))
        }
      })
    })
  }

  const startScan = async () => {
    if (!file || loading) return

    setLoading(true)
    setError('')
    setProgress(4)
    setStatusMessage('Uploading package')
    setActiveStage('queued')
    setActiveScanId('')
    setActivityFrame(null)

    try {
      const formData = new FormData()
      formData.append('file', file)

      const response = await apiFetch(`/api/analyze?use_semgrep=${useSemgrep}`, { method: 'POST', body: formData })
      const { data, text } = await readJsonResponse(response)
      if (!response.ok) throw new Error(data?.detail || text || `Server error (${response.status})`)

      let results
      if (looksLikeResults(data)) {
        results = data
      } else if (data?.scan_id) {
        setActivityFrame(data)
        setActiveScanId(data.scan_id)
        setActiveStage(data.stage || 'queued')
        setStatusMessage(data.message || getStageMeta(data.stage).label)
        setProgress(typeof data.progress === 'number' ? data.progress : 6)
        results = data.result || await streamScan(data.scan_id)
      } else {
        throw new Error('Scan queue did not return a scan identifier.')
      }

      saveScanSnapshot(results)
      setHistory(current => [results!, ...current.filter(item => item.scan_id !== results!.scan_id)].slice(0, 8))
      setProgress(100)
      setActiveStage('completed')
      setStatusMessage('Analysis complete')

      navigate(`/scans/${results!.scan_id}/dashboard`, { state: { results } })
    } catch (scanError) {
      setError((scanError as Error).message || 'Scan failed.')
      setProgress(0)
      setActiveStage(DEFAULT_STAGE.id)
      setStatusMessage(DEFAULT_STAGE.label)
      setActiveScanId('')
    } finally {
      setLoading(false)
      setStreaming(false)
    }
  }

  const handleHistoryClick = async (scanId?: string) => {
    navigate(`/scans/${scanId}/dashboard`)
  }

  const handleDeleteScan = async (scanId: string | undefined, event?: MouseEvent<HTMLButtonElement>) => {
    if (event) {
      event.stopPropagation()
      event.preventDefault()
    }
    if (!scanId) return
    if (!window.confirm('Delete this scan? This cannot be undone.')) return

    // Snapshot everything we're about to mutate so we can roll back cleanly if
    // the server rejects the delete. Previously we wiped localStorage before
    // knowing the outcome and had no way to restore it on 5xx / network error.
    let snapshotHistory: LegacyHistoryEntry[] | null = null
    let snapshotScanBlob: string | null = null
    let snapshotCh: string | null = null
    setHistory(prev => {
      snapshotHistory = prev
      return prev.filter(h => h.scan_id !== scanId)
    })
    try {
      snapshotScanBlob = window.localStorage.getItem(`cs_${scanId}`)
      snapshotCh       = window.localStorage.getItem('ch')
      if (snapshotScanBlob !== null) window.localStorage.removeItem(`cs_${scanId}`)
      if (snapshotCh) {
        const parsed = JSON.parse(snapshotCh)
        if (Array.isArray(parsed)) {
          window.localStorage.setItem('ch', JSON.stringify(parsed.filter(e => e.scan_id !== scanId)))
        }
      }
    } catch {
      // best-effort
    }

    const rollback = (reason: string) => {
      if (snapshotHistory) setHistory(snapshotHistory)
      try {
        if (snapshotScanBlob !== null) window.localStorage.setItem(`cs_${scanId}`, snapshotScanBlob)
        if (snapshotCh !== null) window.localStorage.setItem('ch', snapshotCh)
      } catch {
        // ignore
      }
      if (reason) {
        alert(`Could not delete scan: ${reason}. The scan has been restored.`)
      }
    }

    let res
    try {
      res = await apiFetch(`/api/scans/${scanId}`, { method: 'DELETE' })
    } catch {
      rollback('network error')
      return
    }
    if (res.ok || res.status === 404) return   // success (or already gone)
    if (res.aegisServerError || res.status >= 500) {
      rollback(`server error (${res.status})`)
      return
    }
    // 4xx permission / validation — treat as authoritative rejection.
    let detail = `server rejected delete (${res.status})`
    try {
      const body = await res.json()
      if (body?.detail) detail = body.detail
    } catch { /* ignore */ }
    rollback(detail)
  }

  const selectedFileMeta = file
    ? `${getPlatformLabel(file.name)} · ${(file.size / 1024 / 1024).toFixed(1)} MB`
    : 'Drop a package here or browse from disk'

  const stage = activeScanId ? STAGE_ACTIVITY[activeStage] : null
  const stageTitle = stage?.title || (activeScanId ? activeStage : 'Uploading package')
  const realIndex = activeScanId ? REAL_STAGE_ORDER.indexOf(activeStage) : -1
  const percent = activityFrame?.progress
  const activity = loading ? (
    <div className="scan-monitor">
      <div className="monitor-title">
        <img src={aegisIcon} alt="" />
        <strong aria-live="polite">{stageTitle}</strong>
        {typeof percent === 'number' && <b>{Math.round(progress)}%</b>}
      </div>
      <div className="monitor-track" role="progressbar" aria-label="Scan progress" aria-valuenow={percent}>
        <div style={{ width: (percent ?? 0) + '%' }} />
      </div>
      {stage && <div className="monitor-note">{stage.sub}</div>}
      <ol className="monitor-steps" aria-label="Analysis stages">
        {SCAN_TIMELINE.map(step => {
          const done = realIndex > step.at
          return <li key={step.label} className={done ? 'passed' : realIndex === step.at ? 'current' : ''}>
            <span>{done && <Check size={13} strokeWidth={3} />}</span>{step.label}
          </li>
        })}
      </ol>
      <ScanActivity frame={activityFrame} />
      {!embedded && activeScanId && <div className="monitor-id">Scan ID <ScanId id={activeScanId} /></div>}
    </div>
  ) : null

  const scanError = error ? <div role="alert" className="upload-error">{error}</div> : null

  const semgrepOption = <label className="upload-helper" style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
    <input type="checkbox" checked={useSemgrep} disabled={loading} onChange={e => setUseSemgrep(e.target.checked)} />
    Additional Semgrep analysis (may increase scan time)
  </label>
  if (embedded) {
    if (!file) return <EngineeringWorkspace onSelect={pickFile} />
    return (
      <>
      <section className="ad-upload ad-review" aria-label="Android APK analysis">
        <div className="ad-file">
          <FileScan size={26} />
          <div><strong>{file.name}</strong><span>{selectedFileMeta}</span></div>
          {loading && <b className="monitor-badge">{streaming ? 'Live' : activeScanId ? 'Scanning' : 'Uploading'}</b>}
          {!loading && <button type="button" aria-label="Remove APK" onClick={() => { setFile(null); setError('') }}><X size={20} /></button>}
        </div>
        {activity}
        {scanError}
        {!loading && <>
          {semgrepOption}
          <input ref={inputRef} type="file" accept=".apk" hidden onChange={event => {
            pickFile(event.target.files?.[0])
            event.target.value = ''
          }} />
          <div className="ad-actions">
            <button type="button" onClick={() => inputRef.current?.click()}>Change APK</button>
            <button type="button" onClick={startScan}><ScanLine size={17} />Start scan</button>
          </div>
        </>}
      </section>
      {loading && <aside className="ad-panel scan-overview">
        <h2><ScanLine />Scan overview</h2>
        <div>Package<strong>{selectedFileMeta}</strong></div>
        <div>Semgrep<strong>{useSemgrep ? 'Requested' : 'Off'}</strong></div>
        <div>Stage<strong>{stageTitle}</strong></div>
        <div>Scan ID{activeScanId ? <ScanId key={activeScanId} id={activeScanId} /> : 'Pending'}</div>
      </aside>}
      </>
    )
  }

  return (
    <div className="login-page login-page--workspace">
      <div className="ws-home">
        {/* Scan chrome — back to launcher on the left, utility actions on the right */}
        <header className="ws-topbar">
          <div className="ws-topbar__brand">
            <button
              type="button"
              className="ws-util-btn ws-util-btn--back"
              onClick={() => navigate('/')}
              title="Back to the Engineering Workspace"
            >
              <ChevronLeft size={16} /> Workspace
            </button>
            <img src={aegisIcon} alt="Aegis Droid" className="ws-topbar__logo" />
            <div className="ws-topbar__id">
              <h1 className="ws-topbar__name">{selectedModule ? selectedModule.name : 'Scan Application'}</h1>
              <p className="ws-topbar__tagline">Upload a package to begin analysis</p>
            </div>
          </div>
          <nav className="ws-topbar__actions">
            {isAdmin() && (
              <>
                <button
                  type="button"
                  className="ws-util-btn"
                  onClick={() => navigate('/settings/webhooks')}
                  title="Manage webhook notifications"
                >
                  Webhooks
                </button>
                <button
                  type="button"
                  className="ws-util-btn"
                  onClick={() => navigate('/settings/rules')}
                  title="Custom SAST rules"
                >
                  SAST Rules
                </button>
                <button
                  type="button"
                  className="ws-util-btn"
                  onClick={() => navigate('/settings/users')}
                  title="Manage users and roles"
                >
                  Users
                </button>
              </>
            )}
            {getToken() && (
              <button
                type="button"
                className="ws-util-btn ws-util-btn--user"
                onClick={() => { clearAuth(); window.location.reload() }}
                title={`Signed in as ${getUser()?.username ?? '?'} · Click to sign out`}
              >
                {getUser()?.username ?? 'User'} · Sign out
              </button>
            )}
          </nav>
        </header>

        <main className="ws-home__main">
          {/* Upload card — login card visual language; workflow unchanged */}
          <div
            ref={uploadCardRef}
            className={`upload-card upload-card--ws${dragging ? ' is-dragging' : ''}${loading ? ' is-loading' : ''}${selectedModule ? ' is-module-active' : ''}`}
            onDragOver={event => {
              event.preventDefault()
              setDragging(true)
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={event => {
              event.preventDefault()
              setDragging(false)
              pickFile(event.dataTransfer.files?.[0])
            }}
          >
            <div className="upload-intro">
              <div className="upload-intro__title">
                {selectedModule ? selectedModule.name : 'Upload package'}
              </div>
              <div className="upload-intro__copy">
                Drag an APK to begin analysis
              </div>
            </div>

            <button type="button" className={`upload-zone${file ? ' has-file' : ''}`} onClick={() => inputRef.current?.click()}>
              <span className="upload-zone__icon">
                {file ? <FileScan size={26} /> : <UploadCloud size={26} />}
              </span>
              <span className="upload-zone__title">{file ? file.name : 'Drop your package here'}</span>
              <span className="upload-zone__copy">{selectedFileMeta}</span>
              <span className="upload-zone__browse">Browse files <ArrowRight size={13} /></span>
            </button>

            <input ref={inputRef} type="file" accept={selectedModule?.accept || '.apk'} hidden onChange={event => pickFile(event.target.files?.[0])} />

            {activity}
            {scanError}
            {semgrepOption}
            <div className="button-row">
              <button type="button" className="upload-start" disabled={!file || loading} onClick={startScan}>
                {loading ? 'Scanning…' : 'Start scan'}
              </button>
            </div>
          </div>

          {/* Recent scans — compact analyst list */}
          <section className="ws-recent">
            <div className="ws-recent__head">
              <span className="ws-recent__title"><Clock3 size={14} /> Recent scans</span>
              {history.length ? <span className="ws-recent__count">{history.length}</span> : null}
              <button type="button" className="ws-recent__all" onClick={() => navigate('/history')}>View all history →</button>
            </div>

            <div className="ws-recent__list">
              {history.length ? history.slice(0, 8).map((rawEntry, index) => {
                const appName = rawEntry.app_name || rawEntry.filename || 'Untitled scan'
                const packageId = rawEntry.pkg || rawEntry.package || rawEntry.app_info?.package || rawEntry.filename || ''
                const timestamp = rawEntry.scan_time || rawEntry.created_at || rawEntry.updated_at
                const grade = rawEntry.grade || (rawEntry.score as Score | undefined)?.grade || ''
                const scoreVal = (rawEntry.score as Score | undefined)?.score ?? (typeof rawEntry.score === 'number' ? rawEntry.score : null)
                const gradeText = scoreVal != null ? `${grade || '—'} · ${scoreVal}` : (grade || '—')

                return (
                  <div
                    key={rawEntry.scan_id || `${appName}-${index}`}
                    role="button"
                    tabIndex={0}
                    className="ws-scan-row"
                    onClick={() => handleHistoryClick(rawEntry.scan_id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault()
                        handleHistoryClick(rawEntry.scan_id)
                      }
                    }}
                    title="View scan results"
                  >
                    <div className="ws-scan-row__avatar">
                      {rawEntry.icon_data
                        ? <img src={rawEntry.icon_data} alt={appName} />
                        : <span>{appName.charAt(0).toUpperCase()}</span>}
                    </div>
                    <div className="ws-scan-row__id">
                      <div className="ws-scan-row__name">{appName}</div>
                      <div className="ws-scan-row__pkg">{packageId}</div>
                    </div>
                    <span className="ws-scan-row__platform">{getPlatformCode(rawEntry.platform, rawEntry.filename)}</span>
                    <span className="ws-scan-row__grade">{gradeText}</span>
                    <SeverityBadge severity={rowSeverity(rawEntry)} compact />
                    <span className="ws-scan-row__time">{relativeTimestamp(timestamp)}</span>
                    <button
                      type="button"
                      className="ws-scan-row__delete"
                      title="Delete this scan"
                      aria-label="Delete this scan"
                      onClick={(e) => handleDeleteScan(rawEntry.scan_id, e)}
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                )
              }) : (
                <div className="ws-recent__empty">
                  <FileScan size={18} />
                  <span>No scans yet. Upload a package to begin.</span>
                </div>
              )}
            </div>
          </section>
        </main>


      </div>
    </div>
  )
}
