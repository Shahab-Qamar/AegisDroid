"""Shared resource authorization for scan, report and AI routes."""
from fastapi import Depends, HTTPException, Request
from . import context


def require_scan_access(scan_id, user, *, allow_unknown=False):
    if not isinstance(scan_id, str) or not scan_id or any(c in scan_id for c in ("/", "\\", "..", "\x00")):
        raise HTTPException(400, "Invalid scan identity")
    if not context.COLLAB_AVAILABLE:
        raise HTTPException(503, "Scan authorization unavailable")
    # Query directly: collaboration's compatibility helper intentionally fails open.
    from aegis.persistence.database import get_conn
    with get_conn() as conn:
        row = conn.execute("SELECT share_mode, owner FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
    if not row:
        from aegis.persistence.database import _results_path
        if _results_path(scan_id).exists():
            raise HTTPException(409, "Saved result has no visibility metadata; recovery is required")
        if not allow_unknown:
            try:
                job = {"status": "running"} if scan_id in context.scan_jobs.active_ids() else context.scan_jobs.get(scan_id)
            except Exception:
                job = None
            if not job or job.get("status") not in ("queued", "running", "failed"):
                raise HTTPException(404, "Scan visibility metadata not found")
    if row and row["share_mode"] == "private" and user.get("role") not in ("admin", "manager") and row["owner"] != user.get("username"):
        raise HTTPException(403, "This workspace is private")


async def authorize_resources(request: Request, user=Depends(context._require_auth)):
    identities = []
    addressed = set()
    for key in ("scan_id", "a", "b", "baseline", "current", "scan_a", "scan_b"):
        value = request.path_params.get(key) or request.query_params.get(key)
        if value:
            identities.append(value)
            addressed.add(value)
    body = {}
    if "application/json" in request.headers.get("content-type", ""):
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(400, "Invalid JSON")
        if isinstance(body, dict):
            results = body.get("results") or {}
            for value in (body.get("scan_id"), results.get("scan_id") if isinstance(results, dict) else None):
                if value:
                    identities.append(value)
    chat_id = request.path_params.get("chat_id") or (body.get("chat_id") if isinstance(body, dict) else None)
    if chat_id:
        conversation = context.get_conversation(chat_id)
        if conversation:
            linked = conversation.get("scan_id")
            if identities and linked not in identities:
                raise HTTPException(400, "Conversation belongs to another scan")
            identities.append(linked)
            addressed.add(linked)
    for identity in set(identities):
        # A standalone report may include supplied results without a saved scan.
        supplied = isinstance(body, dict) and isinstance(body.get("results"), dict)
        require_scan_access(identity, user, allow_unknown=supplied and identity not in addressed)
    note_id = request.path_params.get("note_id")
    if note_id:
        from aegis.persistence.database import get_conn
        with get_conn() as conn:
            row = conn.execute("SELECT scan_id FROM scan_notes WHERE id=?", (note_id,)).fetchone()
        if row and row["scan_id"] != request.path_params.get("scan_id"):
            raise HTTPException(404, "Note not found in this scan")
    comment_id = request.path_params.get("comment_id")
    if comment_id and user.get("role") not in ("admin", "manager"):
        from aegis.persistence.database import get_conn
        with get_conn() as conn:
            row = conn.execute("SELECT author FROM finding_comments WHERE id=?", (comment_id,)).fetchone()
        if row and row["author"] != user.get("username"):
            raise HTTPException(403, "Only the author or a manager may remove this comment")
    mutates_scan = request.url.path.startswith("/api/scans/") or request.url.path == "/api/analyze" or request.url.path.startswith("/api/comments/")
    if mutates_scan and request.method not in ("GET", "HEAD", "OPTIONS") and user.get("role") == "readonly":
        raise HTTPException(403, "Read-only role cannot modify resources")
