from .schemas import ScanHistoryResponse
"""Scans HTTP routes; analysis engines remain independent of HTTP."""
from fastapi import APIRouter
from .context import (
    COLLAB_AVAILABLE,
    DB_AVAILABLE,
    DECOMPILER_AVAILABLE,
    Depends,
    File,
    FileResponse,
    HTTPException,
    JSONResponse,
    Path,
    PlainTextResponse,
    Query,
    QueueFull,
    REPORT_DIR,
    Request,
    StreamingResponse,
    UPLOAD_DIR,
    UploadFile,
    _app_id_for_scan,
    _audit,
    _client_ip,
    _collab_unavailable,
    _require_admin,
    _require_auth,
    _require_manager,
    _require_writer,
    _save_upload,
    _scan_status_response,
    add_scan_note,
    asyncio,
    cleanup_workspace,
    collab,
    compare_scans,
    delete_scan,
    delete_scan_note,
    export_workspace,
    get_file_content,
    get_scan_findings,
    get_scan_history,
    get_scan_notes,
    get_scan_results,
    get_triage,
    import_workspace,
    inspect_file,
    list_source_files,
    log,
    os,
    runtime_paths,
    safe_results,
    scan_jobs,
    scan_targets,
    set_triage,
    traceback,
    update_scan_note,
    uuid,
)

from .access import authorize_resources

router = APIRouter(dependencies=[Depends(authorize_resources)])

@router.post("/api/analyze")
async def analyze(
    request: Request,
    file: UploadFile = File(...),
    use_jadx: bool = Query(True),
    use_apktool: bool = Query(True),
    use_semgrep: bool = Query(True),
    _user: dict = Depends(_require_auth),
):
    if not file.filename:
        raise HTTPException(400, detail="No file provided")

    ext = Path(file.filename).suffix.lower()
    target = scan_targets.resolve_target(ext)
    if target is None:
        accepted = ", ".join(scan_targets.accepted_extensions())
        raise HTTPException(400, detail=f"Unsupported file type. Accepted scan targets: {accepted}")

    scan_id = str(uuid.uuid4())
    file_path = UPLOAD_DIR / f"{scan_id}{ext}"

    try:
        size = await _save_upload(file, file_path, 200 * 1024 * 1024)

        log.info(f"[{scan_id}] Queued {file.filename} ({size//1024}KB)")
        job = scan_jobs.submit(scan_id, file_path, file.filename, ext, target.platform,
                               use_jadx, use_apktool, owner=_user.get("username", ""), use_semgrep=use_semgrep)
        _audit("scan.started", actor=_user.get("username",""), scan_id=scan_id,
               detail={"filename": file.filename, "platform": job.get("platform","")},
               ip=_client_ip(request))
        return JSONResponse(status_code=202, content=job)
    except QueueFull as e:
        file_path.unlink(missing_ok=True)
        raise HTTPException(429, detail=str(e))
    except HTTPException:
        raise
    except Exception as e:
        file_path.unlink(missing_ok=True)
        log.error(f"[{scan_id}] Queue failed: {e}\n{traceback.format_exc()}")
        raise HTTPException(500, detail=f"Failed to queue analysis: {str(e)}")


@router.get("/api/queue")
async def get_queue_status(_user: dict = Depends(_require_auth)):
    """Return current scan queue state."""
    return scan_jobs.queue_status()


@router.get("/api/scans/{scan_id}/status")
async def get_scan_status(scan_id: str, _user: dict = Depends(_require_auth)):
    payload = _scan_status_response(scan_id)
    if not payload:
        raise HTTPException(404, detail=f"Scan {scan_id} not found")
    return JSONResponse(content=payload)


@router.get("/api/scans/{scan_id}/stream")
async def stream_scan_status(scan_id: str, _user: dict = Depends(_require_auth)):
    """
    Server-Sent Events stream for real-time scan progress.

    Emits data frames at ~400ms intervals while the scan is running.
    Sends a heartbeat comment (': ping') every 5 s to keep the connection
    alive through proxies and load-balancers.
    Closes automatically when status reaches 'completed' or 'failed'.
    """
    import json as _json

    async def _generate():
        heartbeat_counter = 0
        _SSE_INTERVAL   = 0.4   # seconds between data frames
        _HEARTBEAT_EVERY = 12   # frames between heartbeat pings (â‰ˆ5 s)
        _MAX_FRAMES     = 900   # ~6 min hard cap

        for _ in range(_MAX_FRAMES):
            payload = _scan_status_response(scan_id)

            if payload is None:
                yield f"data: {_json.dumps({'status': 'not_found', 'scan_id': scan_id})}\n\n"
                return

            # Strip full result blob from streaming frames to keep payload small.
            # The client fetches the full result separately once 'completed'.
            frame = {k: v for k, v in payload.items() if k != "result"}
            pos = scan_jobs.queue_position(scan_id)
            if pos:
                frame["queue_position"] = pos
            yield f"data: {_json.dumps(frame)}\n\n"

            if payload.get("status") in ("completed", "failed"):
                return

            heartbeat_counter += 1
            if heartbeat_counter >= _HEARTBEAT_EVERY:
                yield ": ping\n\n"
                heartbeat_counter = 0

            await asyncio.sleep(_SSE_INTERVAL)

        # Emit a timeout sentinel so the client can fall back to a regular fetch.
        yield f"data: {_json.dumps({'status': 'timeout', 'scan_id': scan_id})}\n\n"

    return StreamingResponse(
        _generate(),
        media_type="text/event-stream",
        headers={
            "Cache-Control":    "no-cache",
            "X-Accel-Buffering": "no",   # disable nginx proxy buffering
            "Connection":       "keep-alive",
        },
    )


@router.get("/api/scans")
async def list_scans(limit: int = Query(20, ge=1, le=100), _user: dict = Depends(_require_auth)):
    if not DB_AVAILABLE:
        return JSONResponse(content={"scans": [], "db_available": False})
    try:
        hist = get_scan_history(limit, user=_user)
        return JSONResponse(content={"scans": hist["items"], "total": hist["total"], "db_available": True})
    except Exception as e:
        log.error(f"list_scans error: {e}")
        return JSONResponse(content={"scans": [], "error": str(e)})


@router.get("/api/scans/history", response_model=ScanHistoryResponse)
async def scans_history(
    limit: int = Query(25, ge=1, le=200),
    offset: int = Query(0, ge=0),
    search: str = Query(""),
    sort: str = Query("created_at"),
    order: str = Query("desc"),
    _user: dict = Depends(_require_auth),
):
    """Paginated, searchable, sortable scan history (metadata only)."""
    if not DB_AVAILABLE:
        return JSONResponse(content={"items": [], "total": 0, "db_available": False})
    hist = get_scan_history(limit=limit, offset=offset, search=search, sort=sort, order=order, user=_user)
    return JSONResponse(content={**hist, "db_available": True, "limit": limit, "offset": offset})


@router.get("/api/scans/compare")
async def compare_scans_endpoint(a: str = Query(...), b: str = Query(...), _user: dict = Depends(_require_auth)):
    """Diff two persisted scans (a=baseline, b=current)."""
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database not available")
    return JSONResponse(content=compare_scans(a, b))


@router.post("/api/scans/cleanup")
async def scans_cleanup(_user: dict = Depends(_require_admin)):
    """Remove orphaned result dirs + broken records. Never deletes active scans."""
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database not available")
    active = scan_jobs.active_ids()
    return JSONResponse(content=cleanup_workspace(active_ids=active))


@router.post("/api/scans/export")
def scans_export(_user: dict = Depends(_require_admin)):
    """Export the whole workspace (results + reports + metadata) as a zip.

    Sync def so FastAPI runs the blocking zip build in a worker thread (never on
    the event loop). The zip is written to UPLOAD_DIR â€” NOT inside the results or
    reports dirs it bundles â€” so it can't recursively include itself."""
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database not available")
    if scan_jobs.active_ids():
        raise HTTPException(409, detail="Wait for active scans before exporting a workspace")
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    out = UPLOAD_DIR / f"workspace_{uuid.uuid4().hex}.zip"
    try:
        export_workspace(str(out), reports_dir=str(REPORT_DIR))
    except Exception as e:
        log.error(f"workspace export failed: {e}")
        raise HTTPException(500, detail="Workspace export failed")
    return FileResponse(str(out), media_type="application/zip", filename="workspace.zip")


@router.post("/api/scans/import")
async def scans_import(file: UploadFile = File(...), _user: dict = Depends(_require_admin)):
    """Import a previously-exported workspace.zip (idempotent â€” no duplicates)."""
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database not available")
    if scan_jobs.active_ids():
        raise HTTPException(409, detail="Wait for active scans before importing a workspace")
    from starlette.concurrency import run_in_threadpool
    tmp = UPLOAD_DIR / f"import_{uuid.uuid4().hex}.zip"
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    try:
        await _save_upload(file, tmp, 512 * 1024 * 1024)
        report = await run_in_threadpool(import_workspace, str(tmp))
        return JSONResponse(content=report)
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(400, detail=f"Workspace import rejected: {e}")
    except Exception as e:
        log.error(f"workspace import failed: {e}")
        raise HTTPException(500, detail="Workspace import failed; inspect the recovery log")
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass


@router.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str, _user: dict = Depends(_require_auth)):
    if not DB_AVAILABLE:
        payload = _scan_status_response(scan_id)
        if payload and payload.get("result"):
            return JSONResponse(content=payload["result"])
        raise HTTPException(503, detail="Database not available")

    # Workspace sharing (point 6): a 'private' scan is visible only to its owner
    # or a manager/admin. 'shared'/'team' stay visible to all authenticated users
    # (preserving prior single-tenant behaviour).
    if COLLAB_AVAILABLE and not collab.can_view(scan_id, _user):
        raise HTTPException(403, detail="This workspace is private")

    results = get_scan_results(scan_id)
    if not results:
        payload = _scan_status_response(scan_id)
        if payload and payload.get("result"):
            return JSONResponse(content=payload["result"])
        raise HTTPException(404, detail=f"Scan {scan_id} not found")
    from collections import Counter
    from aegis.assessment.findings.normalization import finding_key
    rows = [*(results.get("findings") or []), *(results.get("suppressed_findings") or [])]
    counts = Counter(f.get("finding_key") or finding_key(f) for f in rows)
    for finding in rows:
        finding.setdefault("finding_key", finding_key(finding))
        if counts[finding["finding_key"]] > 1:
            finding["finding_key_ambiguous"] = True
    return JSONResponse(content=safe_results(results))


def _require_unambiguous_finding_key(scan_id: str, key: str) -> None:
    """Refuse multi-row analyst-state joins without changing historical identity."""
    from aegis.assessment.findings.normalization import finding_key
    results = get_scan_results(scan_id) or {}
    matches = [f for bucket in ("findings", "suppressed_findings") for f in results.get(bucket) or []
               if (f.get("finding_key") or finding_key(f)) == key]
    if len(matches) > 1:
        raise HTTPException(409, detail="Ambiguous historical finding key; analyst state cannot be attributed to one row")


@router.get("/api/scans/{scan_id}/findings")
async def get_findings(scan_id: str, severity: str = None, _user: dict = Depends(_require_auth)):
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database not available")
    findings = get_scan_findings(scan_id, severity)
    return JSONResponse(content={"findings": findings, "count": len(findings)})


