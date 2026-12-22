from .schemas import HealthResponse
"""Health HTTP routes; analysis engines remain independent of HTTP."""
from fastapi import APIRouter
from .context import (
    DB_AVAILABLE,
    DECOMPILER_AVAILABLE,
    JSONResponse,
)

router = APIRouter()

@router.get("/api/health", response_model=HealthResponse)
def health():
    tools = {}
    if DECOMPILER_AVAILABLE:
        try:
            from aegis.intake.decompiler import apktool_available; from aegis.intake.decompiler import jadx_available

            tools = {"jadx": jadx_available(), "apktool": apktool_available()}
        except Exception:
            tools = {"jadx": False, "apktool": False}
    return JSONResponse(
        content={
            "status": "ok",
            "tool": "Aegis Droid",
            "version": "1.2.0",
            "db": DB_AVAILABLE,
            "tools": tools,
        }
    )

