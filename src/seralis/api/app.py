"""FastAPI application factory for Seralis (Local-First, CORS localhost, SG-06..SG-10)."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from seralis import __version__
from seralis.api.auth import AuthService
from seralis.api.routes_audits import router as audits_router
from seralis.api.routes_auth import router as auth_router
from seralis.api.routes_core_net import router as core_net_router
from seralis.api.routes_discover import router as discover_router
from seralis.api.routes_hostsec import router as hostsec_router
from seralis.api.routes_link_budget import router as link_budget_router
from seralis.api.routes_ops import router as ops_router
from seralis.api.routes_pqc import router as pqc_router
from seralis.api.routes_telemetry import router as telemetry_router
from seralis.api.security_middleware import attach_security_middlewares
from seralis.api.state import AuditStore
from seralis.core.errors import GuardViolationError, ParameterError
from seralis.core.logging import configure_logging
from seralis.core.resources import resource_path


def create_app(
    *,
    auth_service: AuthService | None = None,
    audit_store: AuditStore | None = None,
    work_dir: Path | None = None,
    require_auth_globally: bool | None = None,
    max_body_bytes: int = 10 * 1024 * 1024,
    rate_limit_rpm: int = 600,
    launch_token: str | None = None,
) -> FastAPI:
    """Build the Seralis FastAPI application with strict localhost CORS & guard error handling."""
    configure_logging(os.environ.get("SERALIS_LOG_LEVEL", "INFO"))

    app = FastAPI(
        title="Seralis API",
        version=__version__,
        description=(
            "Offline Multi-Vendor Network Security & Post-Quantum Cryptography (NIST IR 8547) API."
        ),
    )

    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["127.0.0.1", "localhost", "testserver"],
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:18420",
            "http://localhost:18420",
        ],
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Idempotency-Key",
            "X-Seralis-Launch-Token",
        ],
    )

    app.state.auth_service = auth_service or AuthService(
        jwt_secret=os.environ.get("SERALIS_JWT_SECRET")
    )
    app.state.audit_store = audit_store or AuditStore(work_dir=work_dir)

    global_auth = (
        require_auth_globally
        if require_auth_globally is not None
        else os.environ.get("SERALIS_REQUIRE_AUTH", "0").strip() in ("1", "true", "TRUE", "yes")
    )
    resolved_launch_token = (
        launch_token
        if launch_token is not None
        else (os.environ.get("SERALIS_LAUNCH_TOKEN", "").strip() or None)
    )
    attach_security_middlewares(
        app,
        require_auth_globally=global_auth,
        max_body_bytes=max_body_bytes,
        rate_limit_rpm=rate_limit_rpm,
        launch_token=resolved_launch_token,
    )

    # Optional local dev bootstrap account only when explicitly requested via env vars.
    boot_user = os.environ.get("SERALIS_BOOTSTRAP_ADMIN_USER")
    boot_pass = os.environ.get("SERALIS_BOOTSTRAP_ADMIN_PASSWORD")
    if boot_user and boot_pass and app.state.auth_service.get_user(boot_user) is None:
        app.state.auth_service.create_user(username=boot_user, password=boot_pass, role="admin")

    @app.exception_handler(GuardViolationError)
    async def _guard_handler(_request: Request, exc: GuardViolationError) -> JSONResponse:
        return JSONResponse(
            status_code=400,
            content={"guard_id": exc.guard_id, "detail": exc.reason},
        )

    @app.exception_handler(ParameterError)
    async def _parameter_handler(_request: Request, exc: ParameterError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    app.include_router(auth_router)
    app.include_router(audits_router)
    app.include_router(pqc_router)
    app.include_router(ops_router)
    app.include_router(discover_router)
    app.include_router(link_budget_router)
    app.include_router(core_net_router)
    app.include_router(telemetry_router)
    app.include_router(hostsec_router)

    # Serve pre-built React frontend directly on local loopback for 1-click launch.
    dist_dir = resource_path("frontend", "dist")
    if (dist_dir / "index.html").is_file():
        if resolved_launch_token:

            @app.get("/_seralis_boot", include_in_schema=False)
            async def _seralis_boot(token: str = "") -> RedirectResponse:
                resp = RedirectResponse(url="/", status_code=302)
                if token and token == resolved_launch_token:
                    resp.set_cookie(
                        key="seralis_launch_token",
                        value=resolved_launch_token,
                        httponly=True,
                        samesite="strict",
                        path="/",
                    )
                return resp

        app.mount("/", StaticFiles(directory=str(dist_dir), html=True), name="seralis_ui")
    return app


app = create_app()
