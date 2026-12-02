export function elapsedSeconds(start?: string | null, end = Date.now()) {
    const timestamp = Date.parse(start ?? "");
    return Number.isFinite(timestamp) ? Math.max(0, Math.floor((end - timestamp) / 1000)) : 0;
}
export function formatElapsed(seconds: number) {
    const value = Math.max(0, Math.floor(seconds));
    return `${String(Math.floor(value / 60)).padStart(2, '0')}:${String(value % 60).padStart(2, '0')}`;
}
