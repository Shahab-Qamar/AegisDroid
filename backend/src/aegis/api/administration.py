"""Administration HTTP routes; analysis engines remain independent of HTTP."""
from fastapi import APIRouter
from .context import (
    Depends,
    HTTPException,
    JSONResponse,
    Query,
    Request,
    _audit,
    _require_admin,
    _require_auth,
    check_policy,
    create_rule,
    create_webhook,
    delete_rule,
    delete_webhook,
    get_audit_log,
    get_policy,
    get_rule,
    list_rules,
    list_webhooks,
    set_policy,
    update_rule,
    update_webhook,
)

router = APIRouter()

@router.get("/api/webhooks")
async def api_list_webhooks(_admin: dict = Depends(_require_admin)):
    return list_webhooks()


@router.post("/api/webhooks")
async def api_create_webhook(request: Request, _admin: dict = Depends(_require_admin)):
    body = await request.json()
    try:
        wh = create_webhook(
            label=body.get("label", ""),
            url=body.get("url", ""),
            type_=body.get("type", "generic"),
            events=body.get("events", ["scan.completed"]),
            secret=body.get("secret", ""),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return wh


@router.patch("/api/webhooks/{wid}")
async def api_update_webhook(wid: int, request: Request, _admin: dict = Depends(_require_admin)):
    body = await request.json()
    try:
        wh = update_webhook(wid, **body)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if wh is None:
        raise HTTPException(status_code=404, detail="Webhook not found")
    return wh


@router.delete("/api/webhooks/{wid}")
async def api_delete_webhook(wid: int, _admin: dict = Depends(_require_admin)):
    delete_webhook(wid)
    return {"message": "Webhook deleted"}


@router.post("/api/webhooks/{wid}/test")
async def api_test_webhook(wid: int, _admin: dict = Depends(_require_admin)):
    """Send a test payload to a webhook."""
    wh_list = list_webhooks()
    wh = next((w for w in wh_list if w["id"] == wid), None)
    if wh is None:
        raise HTTPException(status_code=404, detail="Webhook not found")
    # Fetch full row including secret (list_webhooks strips it)
    from aegis.integrations.webhooks import _conn as _wh_conn; from aegis.integrations.webhooks import _deliver
    with _wh_conn() as _c:
        _row = _c.execute("SELECT * FROM webhooks WHERE id = ?", (wid,)).fetchone()
    if not _row:
        raise HTTPException(status_code=404, detail="Webhook not found")
    wh_full = dict(_row)

    test_summary = {
        "scan_id":   "test-00000000",
        "app_name":  "TestApp",
        "platform":  "android",
        "status":    "completed",
        "score":     72,
        "grade":     "C",
        "findings_by_severity": {"critical": 0, "high": 2, "medium": 5, "low": 3},
        "report_url": "",
    }
    try:
        _deliver(wh_full, "scan.completed", test_summary)
        return {"message": "Test payload delivered successfully"}
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Delivery failed: {str(e)}")


@router.get("/api/audit")
async def api_get_audit(
    limit: int = Query(100, ge=1, le=500),
    event: str = Query(""),
    actor: str = Query(""),
    _user: dict = Depends(_require_admin),
):
    """Return recent audit log entries (admin only)."""
    entries = get_audit_log(limit=limit, event_filter=event, actor_filter=actor)
    return JSONResponse(content={"entries": entries, "count": len(entries)})


@router.get("/api/rules")
async def api_list_rules(
    platform: str = Query(""),
    enabled_only: bool = Query(False),
    _user: dict = Depends(_require_auth),
):
    """List custom SAST rules."""
    return list_rules(platform=platform, enabled_only=enabled_only)


@router.post("/api/rules")
async def api_create_rule(request: Request, _user: dict = Depends(_require_admin)):
    """Create a custom SAST rule (admin only)."""
    body = await request.json()
    try:
        rule = create_rule(body, created_by=_user.get("username", ""))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    _audit("rule.created", actor=_user.get("username", ""), detail={"rule_id": rule["rule_id"], "title": rule["title"]})
    return rule


@router.get("/api/rules/{rule_id}")
async def api_get_rule(rule_id: str, _user: dict = Depends(_require_auth)):
    """Get a single custom SAST rule."""
    rule = get_rule(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


@router.put("/api/rules/{rule_id}")
async def api_update_rule(rule_id: str, request: Request, _user: dict = Depends(_require_admin)):
    """Update a custom SAST rule (admin only)."""
    body = await request.json()
    try:
        rule = update_rule(rule_id, body)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    _audit("rule.updated", actor=_user.get("username", ""), detail={"rule_id": rule_id})
    return rule


@router.delete("/api/rules/{rule_id}")
async def api_delete_rule(rule_id: str, _user: dict = Depends(_require_admin)):
    """Delete a custom SAST rule (admin only)."""
    if not delete_rule(rule_id):
        raise HTTPException(status_code=404, detail="Rule not found")
    _audit("rule.deleted", actor=_user.get("username", ""), detail={"rule_id": rule_id})
    return {"deleted": True}


@router.get("/api/policy")
async def api_get_policy(_user: dict = Depends(_require_auth)):
    """Return the current scan policy thresholds."""
    return get_policy()


@router.put("/api/policy")
async def api_set_policy(request: Request, _user: dict = Depends(_require_admin)):
    """Update scan policy thresholds (admin only)."""
    body = await request.json()
    updated = set_policy(body)
    _audit("policy.updated", actor=_user.get("username",""), detail={"changes": body})
    return updated


@router.post("/api/policy/check")
async def api_check_policy(request: Request, _user: dict = Depends(_require_auth)):
    """
    Evaluate scan results against the current policy.
    Body: { results: {...}, overrides: { max_critical: 0, ... } }
    Returns: { passed, verdict, score, reasons, policy, summary }
    """
    body      = await request.json()
    results   = body.get("results") or body
    overrides = body.get("overrides") or {}
    verdict   = check_policy(results, overrides if overrides else None)
    status    = 200 if verdict["passed"] else 422
    return JSONResponse(content=verdict, status_code=status)

