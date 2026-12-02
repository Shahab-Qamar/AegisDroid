// Consumed metadata from ScanHistoryItem/ScanHistoryResponse in api/schemas.py.
export interface ScanHistoryItem {
    scan_id: string;
    app_name?: string | null;
    package?: string | null;
    filename?: string | null;
    grade?: string | null;
    score?: number | null;
    status?: string | null;
    icon_data?: string | null;
    created_at?: string | null;
    completed_at?: string | null;
    scan_time?: string | null;
    trust_score?: number | null;
    findings_count?: number | null;
    s_critical?: number | null;
    s_high?: number | null;
    s_medium?: number | null;
    s_low?: number | null;
    source_available: boolean;
}

export interface ScanHistoryResponse {
    items: ScanHistoryItem[];
    total: number;
    db_available: boolean;
    limit?: number | null;
    offset?: number | null;
}

export type HistorySort = 'created_at' | 'app_name' | 'score' | 'trust' | 'findings';
export type HistoryOrder = 'asc' | 'desc';

export interface HistoryParams {
    limit: number;
    offset: number;
    search: string;
    sort: HistorySort;
    order: HistoryOrder;
}
