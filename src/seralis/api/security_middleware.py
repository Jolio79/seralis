"""Self-Hardening FastAPI middleware (Security Headers, Body Cap, Global Auth & Rate Limit)."""

from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from seralis.api.auth import SESSION_COOKIE_NAME, AuthService

_PUBLIC_API_PATHS = frozenset(
    {
        "/api/v1/health",
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
    }
)

_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
}

_UI_CSP_HEADER = (
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    "font-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'"
)


def _is_local_origin(origin: str) -> bool:
    parsed = urlparse(origin.strip())
    return parsed.scheme in ("http", "https") and parsed.hostname in ("127.0.0.1", "localhost")


def attach_security_middlewares(
    app: FastAPI,
    *,
    require_auth_globally: bool = False,
    max_body_bytes: int = 10 * 1024 * 1024,
    rate_limit_rpm: int = 600,
    launch_token: str | None = None,
) -> None:
    """Attach Self-Hardening controls: headers, body-size cap, rate-limit & global JWT gate."""
    request_buckets: dict[str, deque[float]] = defaultdict(deque)

    @app.middleware("http")
    async def _seralis_self_hardening_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        # 1. Payload size guard (prevents RAM/CPU DoS before body parsing)
        content_len = request.headers.get("content-length")
        if content_len is not None:
            try:
                parsed_len = int(content_len)
            except ValueError:
                parsed_len = -1
            if parsed_len < 0 or parsed_len > max_body_bytes:
                resp = JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={
                        "detail": (
                            f"Payload too large ({parsed_len} bytes). "
                            f"Maximum allowed is {max_body_bytes} bytes."
                        )
                    },
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers[k] = v
                return resp

        # 2. Sliding-window API rate limiter (per client IP)
        if rate_limit_rpm > 0 and request.url.path.startswith("/api/v1/"):
            client_ip = request.client.host if request.client else "127.0.0.1"
            now = time.monotonic()
            bucket = request_buckets[client_ip]
            while bucket and (now - bucket[0]) > 60.0:
                bucket.popleft()
            if len(bucket) >= rate_limit_rpm:
                resp = JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={"detail": "API rate limit exceeded. Retry after 60 seconds."},
                    headers={"Retry-After": "60"},
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers[k] = v
                return resp
            bucket.append(now)

        # 2b. Cross-origin POST/PUT/DELETE/PATCH guard (anti-CSRF / DNS rebinding)
        if request.url.path.startswith("/api/v1/") and request.method in (
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
        ):
            origin = request.headers.get("origin", "").strip()
            if origin and not _is_local_origin(origin):
                resp = JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Cross-origin state-changing API request rejected."},
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers[k] = v
                return resp

        # 2c. Per-launch local session token gate when SERALIS_LAUNCH_TOKEN is set
        if (
            launch_token
            and request.method != "OPTIONS"
            and request.url.path.startswith("/api/v1/")
            and request.url.path != "/api/v1/health"
        ):
            supplied = (
                request.headers.get("X-Seralis-Launch-Token")
                or request.cookies.get("seralis_launch_token")
                or ""
            )
            if not secrets.compare_digest(supplied, launch_token):
                resp = JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Local Seralis session token required."},
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers[k] = v
                return resp

        # 3. Global authentication gate when SERALIS_REQUIRE_AUTH=1 (mandatory on a LAN)
        if (
            require_auth_globally
            and request.method != "OPTIONS"
            and request.url.path.startswith("/api/v1/")
            and request.url.path not in _PUBLIC_API_PATHS
        ):
            token: str | None = None
            auth_header = request.headers.get("Authorization")
            if auth_header and auth_header.lower().startswith("bearer "):
                token = auth_header[7:].strip()
            if not token:
                token = request.cookies.get(SESSION_COOKIE_NAME)
            if not token:
                resp = JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={
                        "detail": "Global API authentication required (SERALIS_REQUIRE_AUTH)."
                    },
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers[k] = v
                return resp
            auth_service: AuthService = request.app.state.auth_service
            try:
                auth_service.verify_token(token)
            except HTTPException as exc:
                resp = JSONResponse(
                    status_code=exc.status_code,
                    content={"detail": exc.detail},
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers[k] = v
                return resp

        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            for k, v in _SECURITY_HEADERS.items():
                response.headers.setdefault(k, v)
        else:
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            response.headers.setdefault("Content-Security-Policy", _UI_CSP_HEADER)
            if request.url.path in ("/", "/index.html"):
                response.headers["Cache-Control"] = "no-cache"
        return response
