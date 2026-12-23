from aegis.identity.dependencies import authenticated_user
from .uploads import _save_upload

from aegis.config import load_configuration as _load_configuration
_load_configuration()
from aegis.scans.status import _utcnow, scan_status_response
import asyncio
import logging
import os
from aegis.artifacts.paths import runtime_paths
from aegis.persistence.migrations import upgrade_database
upgrade_database(runtime_paths()["data"] / "aegis.db")
import tempfile as _runtime_tempfile
_previous_temp_environment = None

# Suppress androguard's loguru-based DEBUG spam before any analyzer imports it.
# Under heavy AXML parsing it emits tens of thousands of lines per APK and can
# stall the scan through Docker's log driver.
os.environ.setdefault("LOGURU_LEVEL", "ERROR")
try:
    from loguru import logger as _loguru
    _loguru.remove()
    _loguru.add(lambda _m: None, level="ERROR")
except Exception:
    pass
for _name in ("androguard", "androguard.core", "androguard.core.axml",
              "androguard.core.apk", "androguard.core.analysis"):
    logging.getLogger(_name).setLevel(logging.ERROR)
from pathlib import Path
import traceback
import uuid

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from aegis.scans import targets as scan_targets
from aegis.scans.jobs import JobManager; from aegis.scans.jobs import QueueFull
from aegis.json_utils import safe_results
from aegis.reporting.pdf_generator import generate_pdf
from aegis.reporting.compliance_pdf import generate_compliance_pdf; from aegis.reporting.compliance_pdf import FRAMEWORKS as COMPLIANCE_FRAMEWORKS
from aegis.reporting.sbom_generator import generate_sbom_json
from aegis.scans.policy import check_policy; from aegis.scans.policy import get_policy; from aegis.scans.policy import init_policy_db; from aegis.scans.policy import set_policy
init_policy_db()
from aegis.identity.audit import get_audit_log; from aegis.identity.audit import init_audit_db; from aegis.identity.audit import log_event as _audit
init_audit_db()
from aegis.static.custom_rules import create_rule; from aegis.static.custom_rules import delete_rule; from aegis.static.custom_rules import get_rule; from aegis.static.custom_rules import get_rules_for_scanner; from aegis.static.custom_rules import init_custom_rules_db; from aegis.static.custom_rules import list_rules; from aegis.static.custom_rules import update_rule
init_custom_rules_db()
from aegis.reporting.sarif import results_to_sarif_json
from aegis.integrations.webhooks import create_webhook; from aegis.integrations.webhooks import delete_webhook; from aegis.integrations.webhooks import init_webhooks_db; from aegis.integrations.webhooks import list_webhooks; from aegis.integrations.webhooks import update_webhook
init_webhooks_db()

try:
    from aegis.ai.enrichment import AI_AVAILABLE; from aegis.ai.enrichment import enrich_finding; from aegis.ai.enrichment import enrich_findings_batch; from aegis.ai.enrichment import init_ai_db
    init_ai_db()
except Exception as _ai_err:
    AI_AVAILABLE = False
    _ai_unavailable_message = f"AI module unavailable: {_ai_err}"
    def enrich_finding(*a, **kw): return {"error": _ai_unavailable_message, "cached": False}
    def enrich_findings_batch(*a, **kw): return []

try:
    import aegis.ai.actions as ai_actions
    ai_actions.init_ai_actions_db()
except Exception as _aia_err:
    ai_actions = None
    logging.getLogger("aegis").warning("ai_actions unavailable: %s", _aia_err)

try:
    import aegis.ai.chat as ai_chat
    from aegis.persistence.database import create_conversation; from aegis.persistence.database import list_conversations; from aegis.persistence.database import get_conversation; from aegis.persistence.database import rename_conversation; from aegis.persistence.database import delete_conversation
except Exception as _chat_err:
    ai_chat = None
    logging.getLogger("aegis").warning("ai_chat unavailable: %s", _chat_err)

try:
    from aegis.identity.auth import AUTH_AVAILABLE; from aegis.identity.auth import authenticate_user; from aegis.identity.auth import change_password; from aegis.identity.auth import create_access_token; from aegis.identity.auth import create_api_key; from aegis.identity.auth import create_user; from aegis.identity.auth import get_current_user_from_token; from aegis.identity.auth import init_auth_db; from aegis.identity.auth import list_api_keys; from aegis.identity.auth import list_users; from aegis.identity.auth import revoke_api_key; from aegis.identity.auth import role_at_least; from aegis.identity.auth import set_user_active
    if AUTH_AVAILABLE:
        init_auth_db()
except Exception as _auth_err:
    AUTH_AVAILABLE = False
    print(f"[main] Auth unavailable: {_auth_err}")
    def role_at_least(role, minimum): return True  # fail-open only when auth itself is down

try:
    from aegis.persistence.database import add_scan_note; from aegis.persistence.database import compare_scans; from aegis.persistence.database import delete_scan; from aegis.persistence.database import delete_scan_note; from aegis.persistence.database import get_scan_findings; from aegis.persistence.database import get_scan_history; from aegis.persistence.database import get_scan_notes; from aegis.persistence.database import get_scan_results; from aegis.persistence.database import get_triage; from aegis.persistence.database import set_triage; from aegis.persistence.database import init_db; from aegis.persistence.database import update_scan_note; from aegis.persistence.database import restore_scans_on_startup; from aegis.persistence.database import cleanup_workspace; from aegis.persistence.database import export_workspace; from aegis.persistence.database import import_workspace

    DB_AVAILABLE = True
except Exception as db_error:
    DB_AVAILABLE = False
    print(f"[main] DB unavailable: {db_error}")
    def get_triage(scan_id): return {}
    def set_triage(scan_id, finding_key, state, note="", triaged_by=""): return {}

try:
    import aegis.scans.collaboration as collab
    COLLAB_AVAILABLE = DB_AVAILABLE
except Exception as _collab_err:
    COLLAB_AVAILABLE = False
    print(f"[main] Collaboration layer unavailable: {_collab_err}")

try:
    from aegis.intake.decompiler import get_file_content; from aegis.intake.decompiler import inspect_file; from aegis.intake.decompiler import list_source_files

    DECOMPILER_AVAILABLE = True
except Exception as decompiler_error:
    DECOMPILER_AVAILABLE = False
    print(f"[main] Decompiler unavailable: {decompiler_error}")

try:
    from aegis.artifacts.storage import cleanup_expired as _scan_cleanup_expired
except Exception:
    def _scan_cleanup_expired(*a, **kw): return 0

logging.basicConfig(level=logging.INFO, format="[%(name)s] %(levelname)s %(message)s")
log = logging.getLogger("aegis")

app = FastAPI(
    title="Aegis Droid API",
    description="Mobile Recon Framework",
    version="1.2.0",
)

# CORS — explicit allow-list when credentials are on. The old `["*"]` combined
# with `allow_credentials=True` is rejected by browsers AND is a CSRF footgun.
# Override via `AEGIS_CORS_ORIGINS` (comma-separated) in production.
_cors_env = os.environ.get("AEGIS_CORS_ORIGINS", "").strip()
if _cors_env:
    _cors_origins = [o.strip() for o in _cors_env.split(",") if o.strip()]
else:
    _cors_origins = [
        "http://localhost:9005",
        "http://localhost:5173",
        "http://127.0.0.1:9005",
        "http://127.0.0.1:5173",
        f"http://127.0.0.1:{os.environ.get('AEGIS_FRONTEND_PORT', '5173')}",
        f"http://localhost:{os.environ.get('AEGIS_FRONTEND_PORT', '5173')}",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
)

UPLOAD_DIR = runtime_paths()["uploads"]
REPORT_DIR = runtime_paths()["reports"]

scan_jobs = JobManager()




def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "")


def _scan_status_response(scan_id: str) -> dict | None:
    return scan_status_response(scan_id, scan_jobs, get_scan_results if DB_AVAILABLE else None)


# ─── Auth helpers ─────────────────────────────────────────────────────────────
_bearer = HTTPBearer(auto_error=False)


def _require_auth(credentials: HTTPAuthorizationCredentials = Depends(_bearer)) -> dict:
    return authenticated_user(credentials, available=AUTH_AVAILABLE,
                              get_user=get_current_user_from_token if AUTH_AVAILABLE else None)


def _require_admin(user: dict = Depends(_require_auth)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user


def _require_writer(user: dict = Depends(_require_auth)) -> dict:
    """Any role except read-only may mutate collaboration data
    (triage, comments, assignments)."""
    if not role_at_least(user.get("role"), "analyst"):
        raise HTTPException(status_code=403, detail="Read-only role cannot modify findings")
    return user


def _require_manager(user: dict = Depends(_require_auth)) -> dict:
    """Manager+ for workspace-wide controls (suppressions, sharing)."""
    if not role_at_least(user.get("role"), "manager"):
        raise HTTPException(status_code=403, detail="Manager or admin role required")
    return user


def _collab_unavailable():
    raise HTTPException(status_code=503, detail="Collaboration layer unavailable")


def _auth_unavailable():
    raise HTTPException(status_code=503, detail="Auth dependencies not installed on server")


# ─── Auth endpoints ───────────────────────────────────────────────────────────








# ─── User management (admin only) ─────────────────────────────────────────────






# ─── API key management ────────────────────────────────────────────────────────






# ─── Webhook endpoints (admin only) ───────────────────────────────────────────










# ─── AI Enrichment endpoints ──────────────────────────────────────────────────






# ─── Ask-AI conversational workspace (Phase 11.98) ───────────────────────────
def _load_results_for(scan_id: str) -> dict:
    """Resolve a scan's full results from the persistent store, then in-memory."""
    res = get_scan_results(scan_id) if DB_AVAILABLE else None
    if not res:
        payload = _scan_status_response(scan_id)
        res = (payload or {}).get("result") if payload else None
    return res or {}
















# ─── Policy / CI Gate endpoints ──────────────────────────────────────────────



















@app.on_event("startup")
async def startup():
    global _previous_temp_environment
    paths = runtime_paths()
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    _previous_temp_environment = ({key: os.environ.get(key) for key in ("TEMP", "TMP", "TMPDIR")}, _runtime_tempfile.tempdir)
    for key in ("TEMP", "TMP", "TMPDIR"):
        os.environ[key] = str(paths["tmp"])
    _runtime_tempfile.tempdir = str(paths["tmp"])
    if DB_AVAILABLE:
        try:
            init_db()
            log.info("Database initialized")
        except Exception as e:
            log.warning(f"DB init failed: {e}")
        # Phase 11.99: restore persisted scans; mark any with a missing
        # results.json as BROKEN (never crash on startup).
        try:
            summary = restore_scans_on_startup()
            log.info(f"Restored {summary['ok']}/{summary['total']} scans "
                     f"({summary['broken']} broken)")
        except Exception as e:
            log.warning(f"Scan restore failed: {e}")
        if COLLAB_AVAILABLE:
            try:
                collab.init_collab_db()
                log.info("Collaboration layer initialized")
            except Exception as e:
                log.warning(f"Collab init failed: {e}")
    scan_jobs.start()
    # Best-effort cleanup of stale scan extractions at startup. This also runs
    # after each scan completes in scan_worker.
    try:
        removed = _scan_cleanup_expired(active_ids=scan_jobs.active_ids())
        if removed:
            log.info(f"Cleaned up {removed} expired scan directories")
    except Exception as e:
        log.warning(f"Scan cleanup failed: {e}")

    # User-facing access banner. The backend binds 0.0.0.0:9005; nginx serves the
    # SPA on the same port and reverse-proxies /api to it. Print the real URL last
    # so `docker compose logs backend` ends with the address users should open.
    log.info("=" * 56)
    log.info("  Aegis Droid is ready  →  open  http://localhost:9005")
    log.info("=" * 56)


@app.on_event("shutdown")
async def shutdown():
    from starlette.concurrency import run_in_threadpool
    try:
        await run_in_threadpool(scan_jobs.shutdown)
    finally:
        if _previous_temp_environment is not None:
            environment, _runtime_tempfile.tempdir = _previous_temp_environment
            for key, value in environment.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    # Log full traceback server-side; return an opaque error to the client
    # so we don't leak file paths, internal class names, or stack details.
    log.error(f"Unhandled exception on {request.method} {request.url.path}: {exc}\n{traceback.format_exc()}")
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )


@app.exception_handler(HTTPException)
async def custom_http_handler(request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})










































# ─── Collaboration: finding states, assignment, comments ─────────────────────
# Everything below is keyed by the scan's app_id (package/bundle id) inside the
# collaboration layer, so states/comments/assignments survive a rescan of the
# same app (a new scan_id inherits them automatically).
def _app_id_for_scan(scan_id: str) -> str:
    res = get_scan_results(scan_id)
    if not res:
        raise HTTPException(404, detail="Scan results not found")
    return collab.scope_for_scan(scan_id, res)














# ─── Persistent suppressions (manager+) ──────────────────────────────────────






# ─── Workspace sharing (manager+) ────────────────────────────────────────────
















# ─── Compliance PDF ──────────────────────────────────────────────────────────


# ─── SARIF Export ─────────────────────────────────────────────────────────────




