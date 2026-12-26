"""Routes d'identité et d'administration du backend."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StringConstraints, field_validator, model_validator

from app.core.config import bounded_int
from app.core.permissions import current_user, require, unauthorized
from app.services import accounts, operations

router = APIRouter(prefix="/api", tags=["Sécurité"])
Username = Annotated[str, StringConstraints(
    pattern=accounts.USERNAME_PATTERN,
)]
Password = Annotated[str, StringConstraints(min_length=12, max_length=128)]
SubmittedPassword = Annotated[str, StringConstraints(min_length=1, max_length=128)]
Role = Literal["admin", "analyst", "observer"]


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Username
    password: SubmittedPassword

    @field_validator("username", mode="before")
    @classmethod
    def canonical_username(cls, value):
        # StringConstraints applies its pattern before to_lower.
        if isinstance(value, str):
            value = value.strip()
            if value.isascii():
                return value.lower()
        return value


class CreateUser(Login):
    password: Password
    role: Role


class UpdateUser(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role | None = None
    active: StrictBool | None = None

    @model_validator(mode="after")
    def validate_changes(self):
        if not self.model_fields_set or any(
            getattr(self, field) is None for field in self.model_fields_set
        ):
            raise ValueError("Modification invalide.")
        return self


class ChangePassword(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: SubmittedPassword
    new_password: Password


class RetentionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dry_run: StrictBool = True
    limit: int = Field(default=100, ge=1, le=1000, strict=True)


@router.post("/auth/login")
def login(body: Login, request: Request):
    key = request.client.host if request.client else "unknown"
    request.app.state.login_global.check("all")
    request.app.state.login_clients.check(key)
    ttl = bounded_int("CLOUDSENTINEL_SESSION_SECONDS", 1800, 60, 86400)
    try:
        token = accounts.login(body.username, body.password, ttl, request.state.request_id)
    except accounts.InvalidCredentials:
        raise unauthorized() from None
    return {"access_token": token, "token_type": "bearer", "expires_in": ttl}


@router.get("/auth/me")
def me(user: dict = Depends(current_user)):
    return user


@router.post("/auth/logout", status_code=204)
def logout(request: Request, user: dict = Depends(current_user)):
    accounts.logout(user["id"], request.state.session_digest, request.state.request_id)
    return Response(status_code=204)


@router.post("/auth/change-password", status_code=204)
def change_password(body: ChangePassword, request: Request, user: dict = Depends(current_user)):
    request.app.state.password_changes.check(str(user["id"]))
    try:
        accounts.change_password(user["id"], body.current_password, body.new_password,
                                 request.state.request_id)
    except accounts.InvalidCredentials:
        raise unauthorized() from None
    return Response(status_code=204)


@router.get("/users", dependencies=[Depends(require("users"))])
def users(limit: int = Query(50, ge=1, le=100), after: int = Query(0, ge=0, le=2**63 - 1)):
    return {"items": accounts.list_users(limit, after)}


@router.post("/users", status_code=201)
def create_user(body: CreateUser, request: Request, user: dict = Depends(require("users"))):
    request.app.state.password_changes.check(str(user["id"]))
    return accounts.create_account(body.username, body.password, body.role,
                                   request.state.request_id, user["id"])


@router.patch("/users/{user_id}")
def update_user(
    user_id: Annotated[int, Path(ge=1, le=2**63 - 1)],
    body: UpdateUser,
    request: Request,
    user: dict = Depends(require("users")),
):
    result = accounts.update_account(user_id, body.model_dump(exclude_unset=True),
                                     user["id"], request.state.request_id)
    if result is None:
        raise HTTPException(404, "Compte introuvable.")
    return result


@router.get("/audit", dependencies=[Depends(require("audit"))])
def audit(limit: int = Query(50, ge=1, le=100), before: int | None = Query(None, ge=1, le=2**63 - 1)):
    return {"items": accounts.list_audit(limit, before)}


@router.post("/retention")
def retention(body: RetentionRequest, request: Request, user: dict = Depends(require("retention"))):
    return operations.retention(body.dry_run, body.limit, user["id"], request.state.request_id)


@router.get("/ingestion/status", dependencies=[Depends(require("operations"))])
def ingestion_status():
    return operations.ingestion_status()
