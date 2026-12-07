import { useQuery } from '@tanstack/react-query';
import { apiGet } from '../../api/client';
import { getUser } from '../../lib/auth';
import type { HistoryParams, ScanHistoryResponse } from '../../api/history';
export function useScanHistory(params: HistoryParams) {
    return useQuery({
        queryKey: ['scan-history', getUser()?.username ?? 'anonymous', params],
        queryFn: ({ signal }) => {
            const query = new URLSearchParams(Object.entries(params).map(([key, value]) => [key, String(value)]));
            return apiGet<ScanHistoryResponse>(`/api/scans/history?${query}`, signal);
        },
        retry: false,
        refetchOnWindowFocus: false,
    });
}
