"""Authentication policy shared by application compositions."""
import os

from fastapi import HTTPException


def authenticated_user(credentials, *, available, get_user):
    if not available:
        if os.environ.get("AEGIS_ALLOW_ANONYMOUS", "").lower() not in ("1", "true", "yes"):
            raise HTTPException(503, detail="Authentication subsystem unavailable. Set AEGIS_ALLOW_ANONYMOUS=1 to permit anonymous access for local dev.")
        return {"username": "anonymous", "role": "analyst"}
    header = f"Bearer {credentials.credentials}" if credentials else None
    user = get_user(header)
    if not user:
        raise HTTPException(401, detail="Invalid or missing authentication token")
    return user
