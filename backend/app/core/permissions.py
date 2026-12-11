"""Permissions serveur et résolution de la session Bearer."""

import re

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.security import token_digest
from app.services import accounts


ROLE_PERMISSIONS = {
    "admin": frozenset({"read", "alerts", "operations", "ingest", "users", "audit", "retention",
                        "cloud_read", "cloud_write", "cloud_calibrate"}),
    "analyst": frozenset({"read", "alerts", "operations", "ingest", "cloud_read", "cloud_write"}),
    "observer": frozenset({"read"}),
}
bearer = HTTPBearer(auto_error=False)


def unauthorized():
    return HTTPException(401, "Authentification requise.", headers={"WWW-Authenticate": "Bearer"})


def audit_denial(request: Request, status: int, actor_id=None):
    try:
        request.app.state.denied_audit.check("all")
    except HTTPException:
        return
    accounts.audit("access.denied", status, request.state.request_id,
                   actor_id, best_effort=True)


def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    if credentials is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", credentials.credentials):
        audit_denial(request, 401)
        raise unauthorized()
    digest = token_digest(credentials.credentials)
    user = accounts.session_user(digest)
    if user is None:
        audit_denial(request, 401)
        raise unauthorized()
    request.state.user_id = user["id"]
    request.state.session_digest = digest
    return user


def require(permission: str):
    def check(request: Request, user: dict = Depends(current_user)):
        if permission not in ROLE_PERMISSIONS.get(user["role"], frozenset()):
            audit_denial(request, 403, user["id"])
            raise HTTPException(403, "Permission insuffisante.")
        return user

    return check
