"""Lean v1 authentication: Argon2id, short JWT / HttpOnly cookie, TOTP 2FA & 3-role RBAC."""

from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from collections.abc import Callable
from datetime import timedelta
from typing import Annotated, Literal

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from pydantic import BaseModel

from seralis.core.clock import utc_now

Role = Literal["admin", "auditor", "viewer"]
SESSION_COOKIE_NAME = "seralis_session"


class UserAccount(BaseModel):
    username: str
    password_hash: str
    role: Role
    totp_secret: str | None = None
    totp_enabled: bool = False


class TokenPayload(BaseModel):
    sub: str
    role: Role
    exp: int


class AuthService:
    """In-memory / pluggable local authentication service with rate limiting & Argon2id."""

    def __init__(
        self,
        *,
        jwt_secret: str | None = None,
        token_ttl_minutes: int = 30,
        rate_limit_max_attempts: int = 10,
        rate_limit_window_seconds: int = 60,
    ) -> None:
        self._jwt_secret = jwt_secret or secrets.token_urlsafe(32)
        self._token_ttl = timedelta(minutes=token_ttl_minutes)
        self._hasher = PasswordHasher()
        self._users: dict[str, UserAccount] = {}
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._max_attempts = rate_limit_max_attempts
        self._window_seconds = rate_limit_window_seconds

    def create_user(
        self,
        *,
        username: str,
        password: str,
        role: Role,
        enable_totp: bool = False,
    ) -> tuple[UserAccount, str | None]:
        pw_hash = self._hasher.hash(password)
        totp_secret = pyotp.random_base32() if enable_totp else None
        user = UserAccount(
            username=username,
            password_hash=pw_hash,
            role=role,
            totp_secret=totp_secret,
            totp_enabled=enable_totp,
        )
        self._users[username] = user
        uri = (
            pyotp.TOTP(totp_secret).provisioning_uri(name=username, issuer_name="Seralis")
            if totp_secret
            else None
        )
        return user, uri

    def get_user(self, username: str) -> UserAccount | None:
        return self._users.get(username)

    def _check_rate_limit(self, client_key: str) -> None:
        now = time.monotonic()
        bucket = self._attempts[client_key]
        while bucket and (now - bucket[0]) > self._window_seconds:
            bucket.popleft()
        if len(bucket) >= self._max_attempts:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Retry later.",
            )
        bucket.append(now)

    def authenticate(
        self,
        *,
        username: str,
        password: str,
        totp_code: str | None = None,
        client_key: str = "127.0.0.1",
    ) -> tuple[str, UserAccount]:
        self._check_rate_limit(client_key)
        user = self._users.get(username)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials.",
            )
        try:
            self._hasher.verify(user.password_hash, password)
        except VerifyMismatchError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials.",
            ) from exc

        if user.totp_enabled:
            if not user.totp_secret or not totp_code:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="TOTP 2FA code required.",
                )
            totp = pyotp.TOTP(user.totp_secret)
            if not totp.verify(totp_code, valid_window=1):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid TOTP 2FA code.",
                )

        expires_at = utc_now() + self._token_ttl
        token = jwt.encode(
            {"sub": user.username, "role": user.role, "exp": int(expires_at.timestamp())},
            self._jwt_secret,
            algorithm="HS256",
        )
        return token, user

    def verify_token(self, token: str) -> TokenPayload:
        try:
            decoded = jwt.decode(token, self._jwt_secret, algorithms=["HS256"])
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session token.",
            ) from exc
        return TokenPayload.model_validate(decoded)


def get_auth_service(request: Request) -> AuthService:
    service: AuthService = request.app.state.auth_service
    return service


def get_current_user(
    request: Request,
    auth: Annotated[AuthService, Depends(get_auth_service)],
) -> TokenPayload:
    token: str | None = None
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    if not token:
        token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return auth.verify_token(token)


def require_roles(*allowed_roles: Role) -> Callable[[TokenPayload], TokenPayload]:
    """FastAPI dependency enforcing RBAC roles (admin / auditor / viewer)."""

    def _checker(user: Annotated[TokenPayload, Depends(get_current_user)]) -> TokenPayload:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' is not permitted for this operation.",
            )
        return user

    return _checker
