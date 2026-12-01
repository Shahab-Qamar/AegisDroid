import { apiFetch } from '../lib/auth';
export async function apiGet<T = unknown>(url: string, signal?: AbortSignal): Promise<T> {
    const response = await apiFetch(url, { signal });
    if (!response.ok)
        throw new Error(`Request failed (${response.status})`);
    return response.json();
}
