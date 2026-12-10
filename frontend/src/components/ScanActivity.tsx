import { useEffect, useState } from 'react';
import { elapsedSeconds, formatElapsed } from '../lib/scan-activity';
import type { ScanFrame } from '../api/scan';
const STATE: Record<string, string> = { running: 'Running', completed: 'Finished', partial: 'Partial / timed out', unavailable: 'Unavailable / failed' };
export default function ScanActivity({ frame }: { frame?: ScanFrame | null }) {
    const [now, setNow] = useState(Date.now());
    useEffect(() => {
        const timer = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(timer);
    }, []);
    const activity = frame?.activity;
    const tasks = activity?.tasks || [];
    const updated = activity?.updated_at;
    const age = updated && Number.isFinite(Date.parse(updated)) ? elapsedSeconds(updated, now) : null;
    const current = tasks.filter(task => task.state === 'running');
    const shown = current.length ? current : tasks.slice(-2);
    return <section className="scan-activity" aria-label="Live scan activity">
    <div className="scan-activity__head"><strong>Live activity</strong><span>{frame?.created_at ? `Elapsed ${formatElapsed(elapsedSeconds(frame?.created_at, now))}` : frame ? 'Elapsed time unavailable' : 'Uploading package…'}</span></div>
    <span className="scan-activity__status" role="status">{shown.map(task => `${task.label}: ${STATE[task.state] || task.state}`).join('. ')}</span>
    <div>
      {shown.map(task => <div className="scan-activity__row" key={task.id}>
        <strong>{task.label}</strong>
        <span className="monitor-state" data-state={task.state}>{STATE[task.state] || task.state}</span>
        <span>{formatElapsed(task.state === 'running' ? elapsedSeconds(task.started_at, now) : (task.duration_ms || 0) / 1000)}</span>
      </div>)}
      {!tasks.length ? <p>{frame?.message || 'Waiting for scan updates.'}</p> : null}
    </div>
    {age !== null && <div className="scan-activity__muted">
      {age >= 45 && <strong>Awaiting update · </strong>}Last task update {age}s ago
    </div>}
    {(activity?.events || []).length ? <details><summary>Recent activity</summary>
      {(activity?.events ?? []).slice(-10).map((event, i) => <div className="scan-activity__row" key={`${event.at}:${i}`}>
        <span>{event.label} · {STATE[event.state] || event.state}</span>
        <span>{formatElapsed(elapsedSeconds(frame?.created_at, Date.parse(event.at)))}</span>
      </div>)}
    </details> : null}
  </section>;
}
