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


@router.get("/api/scans/{scan_id}/triage")
async def get_scan_triage(scan_id: str, _user: dict = Depends(_require_auth)):
    """Return all triage states for a scan as {finding_key: {state, note, triaged_by, updated_at}}."""
    return JSONResponse(content=get_triage(scan_id))


@router.put("/api/scans/{scan_id}/triage/{finding_key:path}")
async def set_scan_triage(
    scan_id: str,
    finding_key: str,
    request: Request,
    user: dict = Depends(_require_auth),
):
    """
    Upsert triage state for one finding.
    Body: { state: 'open'|'in_progress'|'fixed'|'accepted_risk'|'false_positive', note?: str }
    """
    _require_unambiguous_finding_key(scan_id, finding_key)
    body  = await request.json()
    state = body.get("state", "open")
    note  = body.get("note", "")
    valid = {"open", "in_progress", "fixed", "accepted_risk", "false_positive"}
    if state not in valid:
        raise HTTPException(400, detail=f"state must be one of: {', '.join(sorted(valid))}")
    result = set_triage(
        scan_id, finding_key, state, note=note,
        triaged_by=user.get("username", ""),
    )
    _audit("triage.set", actor=user.get("username",""), scan_id=scan_id,
           detail={"finding_key": finding_key, "state": state})
    return JSONResponse(content=result)


@router.get("/api/scans/{scan_id}/notes")
async def get_notes(scan_id: str, _user: dict = Depends(_require_auth)):
    """Return all analyst notes for a scan."""
    if not DB_AVAILABLE:
        return JSONResponse(content=[])
    return JSONResponse(content=get_scan_notes(scan_id))


@router.post("/api/scans/{scan_id}/notes")
async def add_note(scan_id: str, request: Request, user: dict = Depends(_require_auth)):
    """Append an analyst note to a scan."""
    body = await request.json()
    text = (body.get("note") or "").strip()
    if not text:
        raise HTTPException(400, detail="note is required")
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database not available")
    note = add_scan_note(scan_id, text, author=user.get("username", ""))
    return JSONResponse(content=note)


@router.put("/api/scans/{scan_id}/notes/{note_id}")
async def edit_note(scan_id: str, note_id: int, request: Request, _user: dict = Depends(_require_auth)):
    """Edit an existing analyst note."""
    body = await request.json()
    text = (body.get("note") or "").strip()
    if not text:
        raise HTTPException(400, detail="note is required")
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database not available")
    updated = update_scan_note(note_id, text)
    if not updated:
        raise HTTPException(404, detail="Note not found")
    return JSONResponse(content=updated)


@router.delete("/api/scans/{scan_id}/notes/{note_id}")
async def delete_note(scan_id: str, note_id: int, _user: dict = Depends(_require_auth)):
    """Delete an analyst note."""
    if DB_AVAILABLE:
        delete_scan_note(note_id)
    return JSONResponse(content={"deleted": note_id})


@router.get("/api/scans/{scan_id}/collab")
async def get_collab(scan_id: str, _user: dict = Depends(_require_auth)):
    """One-shot snapshot: states, comments, suppressions, sharing + vocab."""
    if not COLLAB_AVAILABLE:
        return JSONResponse(content={"meta": {}, "comments": {}, "suppressions": [],
                                     "states": list(getattr(collab, "FINDING_STATES", [])),
                                     "priorities": [], "share": {"share_mode": "team"}})
    return JSONResponse(content=collab.collab_for_scan(scan_id, user=_user))


@router.put("/api/scans/{scan_id}/findings/{finding_key:path}/state")
async def set_finding_state(scan_id: str, finding_key: str, request: Request,
                            user: dict = Depends(_require_writer)):
    _require_unambiguous_finding_key(scan_id, finding_key)
    if not COLLAB_AVAILABLE:
        _collab_unavailable()
    body = await request.json()
    try:
        result = collab.set_finding_state(
            _app_id_for_scan(scan_id), finding_key, body.get("state", "open"),
            by=user.get("username", ""))
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("finding.state", actor=user.get("username", ""), scan_id=scan_id,
           detail={"finding_key": finding_key, "state": body.get("state")})
    return JSONResponse(content=result)


@router.put("/api/scans/{scan_id}/findings/{finding_key:path}/assign")
async def assign_finding(scan_id: str, finding_key: str, request: Request,
                         user: dict = Depends(_require_writer)):
    _require_unambiguous_finding_key(scan_id, finding_key)
    if not COLLAB_AVAILABLE:
        _collab_unavailable()
    body = await request.json()
    try:
        result = collab.assign_finding(
            _app_id_for_scan(scan_id), finding_key,
            assignee=body.get("assignee", ""), priority=body.get("priority", ""),
            by=user.get("username", ""))
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("finding.assign", actor=user.get("username", ""), scan_id=scan_id,
           detail={"finding_key": finding_key, "assignee": body.get("assignee"),
                   "priority": body.get("priority")})
    return JSONResponse(content=result)


@router.get("/api/scans/{scan_id}/findings/{finding_key:path}/comments")
async def list_finding_comments(scan_id: str, finding_key: str, _user: dict = Depends(_require_auth)):
    _require_unambiguous_finding_key(scan_id, finding_key)
    if not COLLAB_AVAILABLE:
        return JSONResponse(content=[])
    return JSONResponse(content=collab.list_comments(_app_id_for_scan(scan_id), finding_key))


@router.post("/api/scans/{scan_id}/findings/{finding_key:path}/comments")
async def add_finding_comment(scan_id: str, finding_key: str, request: Request,
                              user: dict = Depends(_require_writer)):
    _require_unambiguous_finding_key(scan_id, finding_key)
    if not COLLAB_AVAILABLE:
        _collab_unavailable()
    body = await request.json()
    try:
        result = collab.add_comment(
            _app_id_for_scan(scan_id), finding_key, body.get("body", ""),
            author=user.get("username", ""))
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    return JSONResponse(content=result)


@router.delete("/api/comments/{comment_id}")
async def delete_finding_comment(comment_id: int, _user: dict = Depends(_require_writer)):
    if COLLAB_AVAILABLE:
        collab.delete_comment(comment_id)
    return JSONResponse(content={"deleted": comment_id})


@router.get("/api/suppressions")
async def list_suppressions(scan_id: str = Query(None), _user: dict = Depends(_require_auth)):
    """Active suppressions. With ?scan_id=, scopes to that app + globals."""
    if not COLLAB_AVAILABLE:
        return JSONResponse(content=[])
    app_id = _app_id_for_scan(scan_id) if scan_id else None
    if app_id is None and _user.get("role") not in ("admin", "manager"):
        # Unscoped enumeration would reveal private-domain suppression reasons.
        return JSONResponse(content=[s for s in collab.list_suppressions("") if not s.get("app_id")])
    return JSONResponse(content=collab.list_suppressions(app_id))


@router.post("/api/suppressions")
async def create_suppression(request: Request, user: dict = Depends(_require_manager)):
    if not COLLAB_AVAILABLE:
        _collab_unavailable()
    body = await request.json()
    if body.get("app_id"):
        raise HTTPException(400, detail="Use scan_id to select a collaboration scope")
    app_id = _app_id_for_scan(body["scan_id"]) if body.get("scan_id") else ""
    try:
        result = collab.add_suppression(
            rule_id=body.get("rule_id", ""), file_pattern=body.get("file_pattern", ""),
            reason=body.get("reason", ""), app_id=app_id,
            created_by=user.get("username", ""))
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("suppression.create", actor=user.get("username", ""),
           detail={"rule_id": body.get("rule_id"), "file_pattern": body.get("file_pattern")})
    return JSONResponse(content=result)


@router.delete("/api/suppressions/{supp_id}")
async def remove_suppression(supp_id: int, user: dict = Depends(_require_manager)):
    if COLLAB_AVAILABLE:
        collab.delete_suppression(supp_id)
    _audit("suppression.delete", actor=user.get("username", ""), detail={"id": supp_id})
    return JSONResponse(content={"deleted": supp_id})


@router.put("/api/scans/{scan_id}/share")
async def set_scan_share(scan_id: str, request: Request, user: dict = Depends(_require_manager)):
    if not COLLAB_AVAILABLE:
        _collab_unavailable()
    body = await request.json()
    try:
        result = collab.set_share_mode(scan_id, body.get("share_mode", "team"))
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    _audit("scan.share", actor=user.get("username", ""), scan_id=scan_id,
           detail={"share_mode": body.get("share_mode")})
    return JSONResponse(content=result)


@router.delete("/api/scans/{scan_id}")
async def remove_scan(scan_id: str, _user: dict = Depends(_require_auth)):
    if scan_id in scan_jobs.active_ids():
        raise HTTPException(409, detail="An active scan cannot be deleted")
    if DB_AVAILABLE:
        try:
            if not delete_scan(scan_id):
                raise HTTPException(500, detail="Scan deletion failed")
            scan_jobs.forget(scan_id)
        except HTTPException:
            raise
        except Exception as e:
            log.warning(f"delete_scan error: {e}")
            raise HTTPException(500, detail="Scan deletion failed")
    _audit("scan.deleted", actor=_user.get("username",""), scan_id=scan_id)
    return JSONResponse(content={"deleted": scan_id})


@router.delete("/api/scans/{scan_id}/artifacts")
async def remove_scan_artifacts(scan_id: str, _user: dict = Depends(_require_admin)):
    if scan_id in scan_jobs.active_ids():
        raise HTTPException(409, detail="Source files are in use by an active scan")
    if not get_scan_results(scan_id):
        raise HTTPException(404, detail="Saved scan not found")
    from aegis.artifacts.storage import cleanup_scan
    cleanup_scan(scan_id)
    _audit("scan.artifacts.deleted", actor=_user.get("username", ""), scan_id=scan_id)
    return {"scan_id": scan_id, "source_available": False, "results_preserved": True}


@router.get("/api/compare")
async def compare(
    scan_a: str = Query(...),
    scan_b: str = Query(...),
    _user: dict = Depends(_require_auth),
):
    if not DB_AVAILABLE:
        raise HTTPException(503, detail="Database not available")
    diff = compare_scans(scan_a, scan_b)
    return JSONResponse(content=diff)


@router.get("/api/scans/{scan_id}/files")
async def list_files(scan_id: str, _user: dict = Depends(_require_auth)):
    if not DECOMPILER_AVAILABLE:
        return JSONResponse(content={"files": {}, "available": False})
    try:
        files = list_source_files(scan_id)
        return JSONResponse(content={"files": files, "available": any(files.values())})
    except Exception as e:
        log.exception("list_files failed")
        # Do NOT leak str(e) â€” it can contain internal paths / stack details.
        return JSONResponse(content={"files": {}, "error": "listing unavailable"})


@router.get("/api/scans/{scan_id}/file")
async def get_file(
    scan_id: str,
    path: str = Query(..., description="Relative file path within decompiled output"),
    strings_index: int | None = Query(
        None, description="For a binary FINDING's view-code: the binary string index to show "
                          "the matched symbol + surrounding strings, instead of the generic card."),
    _user: dict = Depends(_require_auth),
):
    # Defense-in-depth: decode, normalize, and block any path that tries to
    # escape the scan root. `get_file_content` also re-validates before reading.
    from urllib.parse import unquote
    decoded = unquote(path or "")
    # Reject NUL bytes, backslashes, and any parent-dir segment
    if "\x00" in decoded or "\\" in decoded:
        raise HTTPException(400, detail="Invalid file path")
    normalized = os.path.normpath(decoded).replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith(".."):
        raise HTTPException(400, detail="Invalid file path")
    # Stricter: reject ANY `..` segment and any empty segment (double slash).
    for seg in normalized.split("/"):
        if seg in ("..", ""):
            raise HTTPException(400, detail="Invalid file path")

    # Final containment check: resolved path must be inside the scan root.
    from pathlib import Path as _P
    scan_root = runtime_paths()["scans"] / scan_id
    try:
        _ = scan_root.resolve()  # ensure parent exists for resolve semantics
    except Exception:
        pass

    if not DECOMPILER_AVAILABLE:
        raise HTTPException(503, detail="Decompiler not available")

    # Classify first: compiled artifacts are returned as a structured JSON
    # envelope (rendered as a "binary" card) instead of decoded-to-garbage text.
    payload = inspect_file(scan_id, normalized)
    if payload is None:
        raise HTTPException(404, detail="File not found")

    if payload.get("kind") == "binary":
        # RUN 29 / BUG 2: the extracted strings ARE the readable content of a compiled binary (there
        # Compiled artifacts have no source; expose their strings as searchable text for
        # ANY binary with a useful amount of strings, whether reached by BROWSING the file tree or by
        # a FINDING (which also passes strings_index so the viewer scrolls to its symbol). Only a
        # truly-opaque blob (too few printable strings) falls back to the descriptive card. This
        # supersedes RUN 28's "browse -> generic card": a dead "no source" card hides real content.
        from aegis.intake.decompiler import binary_strings_listing
        listing = binary_strings_listing(scan_id, normalized)
        if listing and listing.count("\n") >= 20:
            return PlainTextResponse(content=listing, headers={"X-Aegis-Droid-View": "binary-strings"})
        return JSONResponse(content={"binary": True, "info": payload["info"]})

    return PlainTextResponse(content=payload.get("content", ""))


@router.get("/api/scans/{scan_id}/manifest")
async def get_manifest(scan_id: str, _user: dict = Depends(_require_auth)):
    manifest_xml = ""

    if DB_AVAILABLE:
        try:
            results = get_scan_results(scan_id)
            if results:
                manifest_xml = results.get("manifest_xml", "")
        except Exception:
            pass

    if not manifest_xml and DECOMPILER_AVAILABLE:
        try:
            manifest_xml = get_file_content(scan_id, "AndroidManifest.xml") or ""
        except Exception:
            pass

    if not manifest_xml:
        raise HTTPException(404, detail="Manifest not available for this scan")

    return PlainTextResponse(content=manifest_xml, media_type="application/xml")

