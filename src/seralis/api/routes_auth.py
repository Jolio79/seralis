"""Authentication & health routes for Seralis API."""

from __future__ import annotations

import os
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel

from seralis import __version__
from seralis.api.auth import (
    SESSION_COOKIE_NAME,
    AuthService,
    Role,
    TokenPayload,
    get_auth_service,
    get_current_user,
)

router = APIRouter(prefix="/api/v1", tags=["auth"])


class HealthResponse(BaseModel):
    status: str
    version: str
    mode: str = "local-first"


class LoginRequest(BaseModel):
    username: str
    password: str
    totp_code: str | None = None


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: Role


class MeResponse(BaseModel):
    username: str
    role: Role


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok", version=__version__)


@router.post("/auth/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> LoginResponse:
    client_ip = request.client.host if request.client else "127.0.0.1"
    token, user = auth.authenticate(
        username=payload.username,
        password=payload.password,
        totp_code=payload.totp_code,
        client_key=client_ip,
    )
    secure_cookie = os.environ.get("SERALIS_SECURE_COOKIES", "0").strip() in ("1", "true", "TRUE")
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=secure_cookie,
        max_age=1800,
    )
    return LoginResponse(access_token=token, username=user.username, role=user.role)


@router.post("/auth/logout")
def logout(response: Response) -> dict[str, str]:
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"status": "logged_out"}


@router.get("/auth/me", response_model=MeResponse)
def me(user: Annotated[TokenPayload, Depends(get_current_user)]) -> MeResponse:
    return MeResponse(username=user.sub, role=user.role)
