import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { Activity, ArrowRight, ChevronDown, ChevronRight, History, LayoutGrid, LogOut, RefreshCw, Settings, Smartphone } from 'lucide-react';
import ScanApp from '../scans/ScanApp';
import { whiteMark } from '../../assets/brandLogos';
import { clearAuth, getUser, isAdmin } from '../../lib/auth';
import { apiGet } from '../../api/client';
import { formatTimestamp } from '../../lib/scan-data';
import { useScanHistory } from '../scans/useScanHistory';
import './home.css';

type Health = { status: string; db: boolean; tools?: { jadx?: boolean; apktool?: boolean } };

function Environment() {
    const health = useQuery({
        queryKey: ['workspace-health'],
        queryFn: ({ signal }) => apiGet<Health>('/api/health', signal),
        retry: false,
    });
    const data = health.isError ? undefined : health.data;
    const rows = [
        ['Backend', data && data.status === 'ok', 'Connected'],
        ['Database', data?.db, 'Connected'],
        ['JADX', data?.tools?.jadx, 'Available'],
        ['Apktool', data?.tools?.apktool, 'Available'],
    ] as const;
    return <aside className="ad-panel">
        <h2><Activity/>Analysis environment
            <button aria-label="Refresh environment" disabled={health.isFetching} onClick={() => void health.refetch()}><RefreshCw size={16}/></button>
        </h2>
        {rows.map(([label, ready, status]) => <div key={label}>{label}
            <span className={ready ? 'ready' : ''}>{health.isPending ? 'Checking…' : ready == null ? 'Unknown' : ready ? status : 'Unavailable'}</span>
        </div>)}
        {health.isError && <p role="alert">Couldn’t check the environment. Try refreshing.</p>}
    </aside>;
}

function Recent() {
    const history = useScanHistory({ limit: 4, offset: 0, search: '', sort: 'created_at', order: 'desc' });
    const items = history.data?.items;
    return <section className="ad-recent">
        <h2><History/>Recent assessments<Link to="/history">View all <ArrowRight size={16}/></Link></h2>
        {history.isPending ? <p>Loading assessments…</p> :
         history.isError || history.data?.db_available === false ? <p>Scan history is unavailable. <button onClick={() => void history.refetch()}>Retry</button></p> :
         !items?.length ? <p>Your saved assessments will appear here after your first scan.</p> :
         <><div className="ad-row ad-labels"><span>Application</span><span>Risk grade</span><span>Findings</span><span>Date</span></div>
            {items.map(item => {
                const broken = item.status === 'BROKEN';
                const details = <>
                    <strong><Smartphone size={17}/><span>{item.app_name || item.filename || 'Untitled'}</span></strong>
                    <span>{broken ? 'Broken' : item.grade || '—'}</span>
                    <span>{item.findings_count ?? '—'}</span>
                    <span>{formatTimestamp(item.completed_at || item.created_at || item.scan_time)}</span>
                </>;
                return broken ? <div className="ad-row" key={item.scan_id}>{details}</div> :
                    <Link className="ad-row" key={item.scan_id} to={`/scans/${encodeURIComponent(item.scan_id)}/dashboard`}>{details}<ChevronRight size={16}/></Link>;
            })}
        </>}
    </section>;
}

export default function Home() {
    const username = getUser()?.username || 'User';
    return <div className="ad-home">
        <header><nav aria-label="Workspace">
            <Link className="ad-brand" to="/"><img src={whiteMark} alt=""/>Aegis<span>Droid</span></Link>
            <div className="ad-links">
                <Link to="/" aria-current="page"><LayoutGrid size={16}/>Workspace</Link>
                <Link to="/history"><History size={16}/>Scan history</Link>
                {isAdmin() && <Link to="/settings/rules">SAST Rules</Link>}
            </div>
            {isAdmin() && <details name="utilities">
                <summary aria-label="Administration"><Settings size={19}/></summary>
                <div><Link to="/settings/webhooks">Webhooks</Link><Link to="/settings/users">Users</Link></div>
            </details>}
            <details name="utilities">
                <summary aria-label="Account"><b>{username[0].toUpperCase()}</b><span>{username}</span><ChevronDown size={15}/></summary>
                <div><button onClick={() => { clearAuth(); window.location.reload(); }}><LogOut size={15}/>Sign out</button></div>
            </details>
        </nav></header>
        <main>
            <h1>Android Security Workspace</h1>
            <p>Analyze APKs, investigate findings and review supporting evidence.</p>
            <div className="ad-grid">
                <ScanApp embedded/>
                <Environment/>
            </div>
            <Recent/>
        </main>
    </div>;
}
