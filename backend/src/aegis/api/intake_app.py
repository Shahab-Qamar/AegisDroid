"""Initial authenticated APK/manifest API composition in the current V2 package."""
from contextlib import asynccontextmanager
import logging
import os
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from aegis.api.uploads import _save_upload
from aegis.artifacts.paths import runtime_paths
from aegis.intake import decompiler
from aegis.identity import auth
from aegis.persistence.migrations import upgrade_database
from aegis.identity.dependencies import authenticated_user
from aegis.scans.jobs import JobManager, QueueFull
from aegis.scans.status import scan_status_response
from aegis.workers.input import load_results, run_scan_job

log = logging.getLogger("aegis.input.api")
jobs = JobManager(runner=run_scan_job, result_loader=load_results)
bearer = HTTPBearer(auto_error=False)


@asynccontextmanager
async def lifespan(app):
    if not auth.AUTH_AVAILABLE:
        raise RuntimeError("Authentication dependencies are required")
    for path in runtime_paths().values():
        path.mkdir(parents=True, exist_ok=True)
    upgrade_database(runtime_paths()["data"] / "aegis.db")
    auth.init_auth_db()
    jobs.start()
    try:
        yield
    finally:
        from starlette.concurrency import run_in_threadpool
        await run_in_threadpool(jobs.shutdown)


app = FastAPI(title="Aegis Droid APK and Manifest API", lifespan=lifespan)
app.add_middleware(CORSMiddleware,
                   allow_origins=[o.strip() for o in os.environ.get("AEGIS_CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173").split(",") if o.strip()],
                   allow_credentials=True, allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])


def require_user(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    return authenticated_user(credentials, available=auth.AUTH_AVAILABLE, get_user=auth.get_current_user_from_token)


def require_scan(scan_id: UUID, user=Depends(require_user)):
    identity = str(scan_id)
    job = jobs.get(identity)
    if not job:
        raise HTTPException(404, "Scan not found")
    if user.get("role") not in ("admin", "manager") and job.get("owner") != user.get("username"):
        raise HTTPException(403, "This scan belongs to another user")
    return identity


class Login(BaseModel):
    username: str
    password: str


class PasswordChange(BaseModel):
    new_password: str = Field(min_length=8)


@app.get("/api/health")
def health():
    return {"status": "ok", "tool": "Aegis Droid", "analysis_scope": "input_manifest"}


@app.post("/api/auth/login")
def login(body: Login):
    user = auth.authenticate_user(body.username.strip(), body.password)
    if not user:
        raise HTTPException(401, "Invalid credentials")
    return {"access_token": auth.create_access_token(user["username"], user["role"]),
            "token_type": "bearer", "username": user["username"], "role": user["role"]}


@app.get("/api/auth/me")
def me(user=Depends(require_user)):
    return user


@app.post("/api/auth/change-password")
def change_password(body: PasswordChange, user=Depends(require_user)):
    try:
        auth.change_password(user["username"], body.new_password)
    except ValueError as error:
        raise HTTPException(400, str(error))
    return {"message": "Password updated"}


@app.post("/api/analyze")
async def analyze(file: UploadFile = File(...), use_jadx: bool = Query(True),
                  use_apktool: bool = Query(True), user=Depends(require_user)):
    if user.get("role") == "readonly":
        raise HTTPException(403, "Read-only role cannot submit scans")
    if not file.filename or Path(file.filename).suffix.lower() != ".apk":
        raise HTTPException(400, "An APK file is required")
    scan_id = str(uuid4())
    destination = runtime_paths()["uploads"] / f"{scan_id}.apk"
    try:
        await _save_upload(file, destination, 200 * 1024**2)
        job = jobs.submit(scan_id, destination, file.filename, ".apk", "android", use_jadx,
                          use_apktool, owner=user["username"])
        return JSONResponse(status_code=202, content=job)
    except QueueFull as error:
        destination.unlink(missing_ok=True)
        raise HTTPException(429, str(error))
    except HTTPException:
        raise
    except Exception:
        destination.unlink(missing_ok=True)
        log.exception("Unable to queue APK %s", scan_id)
        raise HTTPException(500, "Unable to queue APK")
    finally:
        await file.close()


@app.get("/api/queue")
def queue(user=Depends(require_user)):
    return jobs.queue_status()


@app.get("/api/scans/{scan_id}/status")
def status(scan_id=Depends(require_scan)):
    return scan_status_response(scan_id, jobs, load_results)


@app.get("/api/scans/{scan_id}")
def results(scan_id=Depends(require_scan)):
    result = load_results(scan_id)
    if result is None:
        raise HTTPException(404, "Results are not available yet")
    return result


@app.get("/api/scans/{scan_id}/manifest")
def manifest(scan_id=Depends(require_scan)):
    return {"manifest_xml": results(scan_id).get("manifest_xml", "")}


@app.get("/api/scans/{scan_id}/files")
def files(scan_id=Depends(require_scan)):
    return decompiler.list_source_files(scan_id)


@app.get("/api/scans/{scan_id}/file")
def source(path: str = Query(...), scan_id=Depends(require_scan)):
    result = decompiler.inspect_file(scan_id, path)
    if result is None:
        raise HTTPException(404, "Source file not found")
    return result
