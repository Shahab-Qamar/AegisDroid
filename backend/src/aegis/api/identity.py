"""Identity HTTP routes; analysis engines remain independent of HTTP."""
from fastapi import APIRouter
from .context import (
    AUTH_AVAILABLE,
    Depends,
    HTTPException,
    Request,
    _audit,
    _auth_unavailable,
    _client_ip,
    _require_admin,
    _require_auth,
    authenticate_user,
    change_password,
    create_access_token,
    create_api_key,
    create_user,
    list_api_keys,
    list_users,
    revoke_api_key,
    set_user_active,
)

router = APIRouter()


@router.post("/api/auth/login")
async def login(request: Request):
    if not AUTH_AVAILABLE:
        _auth_unavailable()
    body = await request.json()
    username = body.get("username", "").strip()
    password = body.get("password", "")
    if not username or not password:
        raise HTTPException(status_code=400, detail="username and password required")
    user = authenticate_user(username, password)
    if not user:
        _audit("auth.login", actor=username, detail={"outcome": "failure"}, ip=_client_ip(request))
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token(user["username"], user["role"])
    _audit("auth.login", actor=user["username"], detail={"outcome": "success", "role": user["role"]}, ip=_client_ip(request))
    return {"access_token": token, "token_type": "bearer", "role": user["role"], "username": user["username"]}


@router.get("/api/auth/bootstrap-status")
async def api_bootstrap_status():
    """Public (pre-login): whether the instance still uses the insecure default
    admin credentials, so the login page can display them for a fresh install and
    hide them once the password is changed. Never returns a non-default password."""
    if not AUTH_AVAILABLE:
        return {"active": False, "username": ""}
    try:
        from aegis.identity.auth import default_admin_active
        return default_admin_active()
    except Exception:
        return {"active": False, "username": ""}


@router.get("/api/auth/me")
async def get_me(user: dict = Depends(_require_auth)):
    return user


@router.post("/api/auth/change-password")
async def api_change_password(request: Request, user: dict = Depends(_require_auth)):
    if not AUTH_AVAILABLE:
        _auth_unavailable()
    body = await request.json()
    new_password = body.get("new_password", "")
    if len(new_password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    try:
        change_password(user["username"], new_password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"message": "Password updated"}


