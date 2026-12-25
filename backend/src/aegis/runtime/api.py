"""Opt-in device discovery, guided Activity probes and scan-scoped evidence."""
from __future__ import annotations

import json
import uuid
import zipfile
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, File, Form, UploadFile
from starlette.concurrency import run_in_threadpool

from aegis.api.context import _require_admin, _require_auth, _load_results_for
from aegis.api.access import require_scan_access
from aegis.runtime.adb import discover_devices; from aegis.runtime.adb import preflight_device
from aegis.runtime.planner import activity_test_plan
from aegis.runtime.execution import DeviceBusy; from aegis.runtime.execution import execute_activity
from aegis.runtime.health import device_health
from aegis.api.uploads import _save_upload
from aegis.artifacts.paths import temporary_workspace
from aegis.artifacts.storage import scan_root

router = APIRouter(prefix="/api/dynamic", tags=["dynamic-starter"])


@router.get("/devices")
async def dynamic_devices(_admin: dict = Depends(_require_admin)):
    return await run_in_threadpool(discover_devices)


@router.get("/devices/{serial}/preflight")
async def dynamic_device_preflight(serial: str, _admin: dict = Depends(_require_admin)):
    try:
        return await run_in_threadpool(preflight_device, serial)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/devices/{serial}/health")
async def dynamic_device_health(serial: str, _admin: dict = Depends(_require_admin)):
    try:
        return await run_in_threadpool(device_health, serial)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/scans/{scan_id}/plan-preview")
async def dynamic_plan_preview(scan_id: str, _user: dict = Depends(_require_auth)):
    require_scan_access(scan_id, _user)
    results = _load_results_for(scan_id)
    if not results:
        raise HTTPException(404, "Saved static scan not found")
    try:
        return activity_test_plan(results)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/scans/{scan_id}/activity-probe")
async def dynamic_activity_probe(scan_id: str, serial: str = Form(...), test_id: str = Form(...),
                                 authorized: bool = Form(False), file: UploadFile = File(...),
                                 user: dict = Depends(_require_admin)):
    require_scan_access(scan_id, user)
    if not authorized:
        raise HTTPException(422, "Authorize installation, Activity launch and cleanup on the selected test device")
    results = _load_results_for(scan_id)
    if not results:
        raise HTTPException(404, "Saved static scan not found")
    try:
        with temporary_workspace() as directory:
            apk = Path(directory) / "input.apk"
            await _save_upload(file, apk, 200 * 1024 * 1024)
            return await run_in_threadpool(execute_activity, results, apk, serial, test_id, user["username"])
    except DeviceBusy as exc:
        raise HTTPException(409, str(exc)) from exc
    except (ValueError, zipfile.BadZipFile) as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/scans/{scan_id}/runs")
async def dynamic_runs(scan_id: str, user: dict = Depends(_require_auth)):
    require_scan_access(scan_id, user)
    if not _load_results_for(scan_id):
        raise HTTPException(404, "Saved static scan not found")
    folder = scan_root(scan_id) / "dynamic"
    records = []
    for path in sorted(folder.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:50]:
        try:
            uuid.UUID(path.stem)
            records.append(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, OSError):
            continue
    return {"runs": records, "limit": 50}
