import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import type { LucideIcon } from 'lucide-react'
import type { ActivityPlan, ActivityRun, DeviceDiscovery, DeviceHealth, HealthValues } from '../../api/dynamic'
import { Activity, AlertTriangle, ArrowRight, BatteryCharging, CheckCircle2, Cpu, Download, FileText, HardDrive, Info, Lock, Play, RefreshCw, Shield, Smartphone, Thermometer, Upload } from 'lucide-react'
import { apiFetch, isAdmin } from '../../lib/auth'
import './DynamicPanel.css'

const THERMAL_LABELS = ['Normal', 'Light', 'Moderate', 'Severe', 'Critical', 'Emergency', 'Shutdown']
const CHECK_LABELS: Record<string, string> = { battery: 'Battery', storage: 'Device storage', memory: 'Memory', thermal: 'Thermal status', screen: 'Screen state', screen_lock: 'Screen lock', shell_identity: 'Shell identity', device_type: 'Device type', package_manager: 'Package manager', logcat_command: 'Logcat command', screenshot_command: 'Screenshot command' }
const STATUS_LABELS = { READY: 'Ready', WARNING: 'Needs attention', BLOCKED: 'Unavailable' }

function displayTime(value?: string) {
  const date = new Date(value || '')
  return value && !Number.isNaN(date.getTime()) ? date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : 'Not recorded'
}

function gigabytes(value?: number | null) {
  return value == null ? 'Not recorded' : `${(value / 1024).toFixed(1)} GB`
}

export default function DynamicPanel({ results }: { results: { scan_id: string } }) {
  const [plan, setPlan] = useState<ActivityPlan | null>(null)
  const [devices, setDevices] = useState<DeviceDiscovery['devices']>([])
  const [runs, setRuns] = useState<ActivityRun[]>([])
  const [serial, setSerial] = useState('')
  const [testId, setTestId] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [authorized, setAuthorized] = useState(false)
  const [busy, setBusy] = useState<'' | 'devices' | 'health' | 'test'>('')
  const [error, setError] = useState('')
  const [disabled, setDisabled] = useState(false)
  const [health, setHealth] = useState<DeviceHealth | null>(null)
  const base = `/api/dynamic/scans/${encodeURIComponent(results.scan_id)}`

  useEffect(() => {
    let active = true
    Promise.all([apiFetch(`${base}/plan-preview`), apiFetch(`${base}/runs`)])
      .then(async ([preview, history]) => {
        if (!active) return
        if (preview.status === 404) { setDisabled(true); return }
        if (!preview.ok || !history.ok) throw new Error('Could not load dynamic plans or retained evidence.')
        const p: ActivityPlan = await preview.json()
        const h: { runs: ActivityRun[] } = await history.json()
        if (active) { setPlan(p); setTestId(p.tests[0]?.test_id || ''); setRuns(h.runs || []) }
      }).catch(e => { if (active) setError(e.message) })
    return () => { active = false }
  }, [base])

  const refreshDevices = async () => {
    setBusy('devices'); setError('')
    try {
      const response = await apiFetch('/api/dynamic/devices')
      const data: DeviceDiscovery = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Device discovery failed')
      setDevices(data.devices || []); setSerial(''); setHealth(null)
      if (data.status !== 'ok') setError(data.detail || data.status)
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) } finally { setBusy('') }
  }

  const checkHealth = async () => {
    setBusy('health'); setError(''); setHealth(null)
    try {
      const response = await apiFetch(`/api/dynamic/devices/${encodeURIComponent(serial)}/health`)
      const data: DeviceHealth & { detail?: string } = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Device health check failed')
      setHealth(data)
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) } finally { setBusy('') }
  }

  const execute = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!file) return
    setBusy('test'); setError('')
    const body = new FormData()
    body.append('serial', serial); body.append('test_id', testId)
    body.append('authorized', String(authorized)); body.append('file', file)
    try {
      const response = await apiFetch(`${base}/activity-probe`, { method: 'POST', body })
      const data: ActivityRun & { detail?: string } = await response.json()
      if (!response.ok) throw new Error(data.detail || 'Activity probe failed')
      setRuns(previous => [data, ...previous.filter(r => r.run_id !== data.run_id)])
    } catch (e) { setError(e instanceof Error ? e.message : String(e)) } finally { setBusy('') }
  }

  const download = (run: ActivityRun) => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(run, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url; link.download = `aegis-runtime-${run.run_id}.json`; link.click()
    URL.revokeObjectURL(url)
  }

  const reading = <K extends keyof HealthValues,>(name: K): Partial<HealthValues[K]> => health?.checks?.[name]?.value || {}
  const thermalSeverity = reading('thermal').severity
  const metrics: [LucideIcon, string, string, string][] = [
    [BatteryCharging, 'Battery', reading('battery').percent == null ? 'Not recorded' : `${reading('battery').percent}%`, reading('battery').charging == null ? 'Charging state unknown' : reading('battery').charging ? 'Charging' : 'On battery'],
    [HardDrive, 'Free storage', gigabytes(reading('storage').available_mb), 'Available on /data'],
    [Cpu, 'Available memory', gigabytes(reading('memory').available_mb), 'Current device RAM'],
    [Thermometer, 'Temperature', reading('battery').temperature_c == null ? 'Not recorded' : `${reading('battery').temperature_c}°C`, 'Battery sensor'],
    [Lock, 'Screen lock', reading('screen_lock').locked == null ? 'Not recorded' : reading('screen_lock').locked ? 'Locked' : 'Unlocked', reading('screen').wakefulness || 'Screen state unknown'],
    [Activity, 'Thermal status', thermalSeverity == null ? 'Not recorded' : THERMAL_LABELS[thermalSeverity] || 'Not recorded', 'Android thermal reading'],
  ]

  return <section className="ws-section dyn-panel">
    <header className="dyn-header">
      <div><span className="dyn-eyebrow">Runtime investigation</span><h1>Guided Activity Test</h1><p>Inspect your device, launch one exported Activity, and review the recorded evidence.</p></div>
      <span className="dyn-tag"><Shield size={14} /> Authorized devices only</span>
    </header>
    {error ? <div className="dyn-notice dyn-notice--warning" role="alert"><AlertTriangle size={18} /><span>{error}</span></div> : null}
    {disabled ? <div className="dyn-notice"><Info size={18} /><p>The optional dynamic API is unavailable. Enable AEGIS_ENABLE_DYNAMIC_STARTER=1 and restart the backend to use it.</p></div> : null}
    {!disabled && isAdmin() && plan ? <>
      <section className="ws-card dyn-device">
        <div className="dyn-section-title"><span className="dyn-icon"><Smartphone size={21} /></span><div><span className="dyn-eyebrow">01 · Connect</span><h2>Test device</h2></div></div>
        <div className="dyn-device-picker"><label htmlFor="dynamic-device">Test device</label><select id="dynamic-device" className="ws-input" value={serial} onChange={e => { setSerial(e.target.value); setHealth(null) }} disabled={!!busy}>
          <option value="">Select a connected device</option>
          {devices.map(d => <option key={d.serial} value={d.serial} disabled={d.state !== 'device'}>{d.serial} · {d.state}</option>)}
        </select></div>
        <button type="button" className="ws-btn" onClick={refreshDevices} disabled={!!busy}><RefreshCw size={15} className={busy === 'devices' ? 'dyn-spin' : ''} />{busy === 'devices' ? 'Discovering…' : 'Discover devices'}</button>
        <button type="button" className="ws-btn ws-btn--primary" onClick={checkHealth} disabled={!!busy || !serial}><Activity size={15} />{busy === 'health' ? 'Checking health…' : 'Check device health'}</button>
      </section>
      <div className="dyn-grid">
        <section className="ws-card dyn-health" aria-label="Device health">
          <div className="dyn-card-heading"><div><span className="dyn-eyebrow">Device snapshot</span><h2 aria-label={health ? `Device health: ${health.status}` : undefined}>Device health</h2></div>
            {health ? <span className={`dyn-status dyn-status--${health.status.toLowerCase()}`}>{health.status === 'READY' ? <CheckCircle2 size={14} /> : <AlertTriangle size={14} />}{STATUS_LABELS[health.status] || health.status}</span> : <span className="dyn-tag">Read-only check</span>}
          </div>
          {health ? <>
            <p className="dyn-meta">{health.serial} · {displayTime(health.observed_at)}{health.reason ? ` · ${health.reason}` : ''}</p>
            <div className="dyn-metrics">{metrics.map(([Icon, label, value, hint]) => <div className="dyn-metric" key={label}><span><Icon size={16} />{label}</span><strong>{value}</strong><small>{hint}</small></div>)}</div>
            {health.warnings?.length ? <div className="dyn-notice dyn-notice--warning"><AlertTriangle size={18} /><div><strong>Before running a test</strong><ul>{health.warnings.map((warning, i) => <li key={i}>{warning}</li>)}</ul></div></div> : null}
            <details className="dyn-details"><summary>Technical readings & limitations</summary>
              <dl>{Object.entries(health.checks || {}).map(([name, check]) => <div key={name} className="dyn-reading"><dt>{CHECK_LABELS[name] || name} <span>{check.status}</span></dt><dd>{Object.entries(check.value || {}).map(([key, value]) => `${key.replaceAll('_', ' ')}: ${value == null ? 'UNKNOWN' : String(value)}`).join(' · ') || 'UNKNOWN'}<br />{check.reason}{check.source ? ` · Source: ${check.source}` : ''}</dd></div>)}</dl>
              {health.capabilities ? <p>Caller: {health.capabilities.caller} · Root shell observed: {health.capabilities.root_shell_observed == null ? 'UNKNOWN' : String(health.capabilities.root_shell_observed)} · Root escalation: {health.capabilities.root_escalation} · Drozer: {health.capabilities.drozer} · Frida: {health.capabilities.frida}</p> : null}
              {health.warning_policy ? <p>Warning thresholds: battery {health.warning_policy.min_battery_percent}% · free storage {health.warning_policy.min_free_storage_mb} MB. {health.warning_policy.meaning}.</p> : null}
              <ul>{(health.limitations || []).map((limit, i) => <li key={i}>{limit}</li>)}</ul>
            </details>
          </> : <div className="dyn-empty"><span className="dyn-empty-icon"><Smartphone size={30} /></span><h3>{busy === 'health' ? 'Reading device health…' : 'Your device at a glance'}</h3><p>Select a connected device and check its health to see battery, storage, memory and screen status.</p></div>}
        </section>
        <form className="ws-card dyn-test" onSubmit={execute}>
          <div className="dyn-card-heading"><div><span className="dyn-eyebrow">02 · Execute</span><h2>Activity test</h2></div><span className="dyn-tag">{plan.tests.length} eligible</span></div>
          <p className="dyn-description">Run a planned Activity using the exact APK from this scan.</p>
          <label className="dyn-field" htmlFor="dynamic-activity">Exported Activity</label>
          <select id="dynamic-activity" className="ws-input" required value={testId} onChange={e => setTestId(e.target.value)} disabled={!!busy}>
            <option value="">Select a planned Activity</option>
            {plan.tests.map(t => <option key={t.test_id} value={t.test_id}>{t.component}</option>)}
          </select>
          {!plan.tests.length ? <p className="dyn-help">No eligible Activities in this saved scan.</p> : null}
          <label className="dyn-field" htmlFor="dynamic-apk">Matching APK</label>
          <div className="dyn-upload"><Upload size={22} /><strong>{file ? file.name : 'Choose the scanned APK'}</strong><span>Click to select an .apk file</span><input id="dynamic-apk" type="file" accept=".apk" required disabled={!!busy} onChange={e => setFile(e.target.files?.[0] || null)} /></div>
          <div className="dyn-flow"><span>Install</span><ArrowRight size={13} /><span>Launch</span><ArrowRight size={13} /><span>Clean up</span></div>
          <label className="dyn-consent"><input type="checkbox" checked={authorized} disabled={!!busy} onChange={e => setAuthorized(e.target.checked)} /><span>I authorize installation, launch and cleanup on this test device.</span></label>
          <button className="ws-btn ws-btn--primary dyn-run" disabled={!!busy || !authorized || !file || !serial || !testId}><Play size={16} />{busy === 'test' ? 'Running Activity test…' : 'Run selected Activity test'}</button>
          <p className="dyn-help">Existing apps are never replaced. A successful test installation is stopped and uninstalled afterward; cleanup failures are reported.</p>
        </form>
      </div>
      <div className="dyn-footnote"><Info size={16} /><p>A successful launch is an observation, not a confirmed vulnerability. Tests run as ADB shell, which differs from access by an ordinary app.</p></div>
    </> : !disabled && !isAdmin() ? <div className="dyn-notice"><Shield size={18} /><p>Administrators can execute device tests. Retained results are available to users with scan access.</p></div> : null}
    <section className="ws-card dyn-evidence">
      <div className="dyn-card-heading"><div><span className="dyn-eyebrow">03 · Review</span><h2>Runtime evidence <span className="dyn-count">{runs.length}</span></h2></div><FileText size={20} /></div>
      {!runs.length ? <div className="dyn-empty dyn-empty--evidence"><FileText size={27} /><div><h3>No tests recorded for this scan</h3><p>Completed and unsuccessful attempts appear here with their observations and cleanup status.</p></div></div> : null}
      {runs.map(run => <article className="dyn-run-record" key={run.run_id}>
        <div className="dyn-record-heading"><div><span className="dyn-tag">{run.execution}</span><h3>{run.test.component}</h3></div><button type="button" className="ws-btn" onClick={() => download(run)}><Download size={15} />Download evidence JSON</button></div>
        <p>{run.reason || run.observation}</p>
        <div className="dyn-record-meta"><span>Cleanup: {run.cleanup}</span><span>Security: {run.security_verdict}</span><span>Caller: {run.caller}</span></div>
        <p className="dyn-meta">{displayTime(run.started_at)} · Device: {run.serial}</p>
        <details className="dyn-details"><summary>Command evidence and limitations</summary>
          {run.commands.map((command, i) => <div key={i}><strong>{command.name}: exit {command.exit_code}</strong><pre className="ws-code">{command.stdout || command.stderr || 'No output'}</pre></div>)}
          <ul>{run.limitations.map((limit, i) => <li key={i}>{limit}</li>)}</ul>
        </details>
      </article>)}
    </section>
  </section>
}
