"""Self-Hardening security tests: Seralis enforces its own OWASP API & HTTP security rules."""

from __future__ import annotations

from fastapi.testclient import TestClient

from seralis.api.app import create_app
from seralis.api.auth import AuthService


def test_api_emits_mandatory_security_headers() -> None:
    app = create_app()
    client = TestClient(app)

    res = client.get("/api/v1/health")
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert res.headers["referrer-policy"] == "no-referrer"
    assert "no-store" in res.headers["cache-control"]
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]


def test_global_auth_blocks_unauthenticated_routes_and_allows_valid_jwt() -> None:
    auth = AuthService(jwt_secret="unit-test-secret-key-min-32-bytes-ok!")
    auth.create_user(username="secops", password="StrongLocalPassword!2026", role="auditor")
    app = create_app(auth_service=auth, require_auth_globally=True)
    client = TestClient(app)

    assert client.get("/api/v1/health").status_code == 200

    # Protected routes across all modules MUST reject unauthenticated calls
    assert client.get("/api/v1/ops/vendors").status_code == 401
    assert client.post("/api/v1/link-budget", json={}).status_code == 401

    # Authenticate and verify JWT unlocks routes cleanly
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "secops", "password": "StrongLocalPassword!2026"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    assert client.get("/api/v1/ops/vendors", headers=headers).status_code == 200


def test_cross_origin_writes_are_rejected() -> None:
    client = TestClient(create_app())
    evil = {"Origin": "https://evil.invalid"}
    assert client.post("/api/v1/pqc/quick-check", json={}, headers=evil).status_code == 403


def test_payload_size_guard_and_rate_limiter_enforced() -> None:
    app = create_app(max_body_bytes=64, rate_limit_rpm=3)
    client = TestClient(app)

    big = client.post(
        "/api/v1/link-budget", content="x" * 200, headers={"Content-Type": "text/plain"}
    )
    assert big.status_code == 413
    assert big.headers["x-content-type-options"] == "nosniff"

    # Rate limit test (4th API call triggers 429)
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/health").status_code == 200
    throttled = client.get("/api/v1/health")
    assert throttled.status_code == 429
    assert throttled.headers["retry-after"] == "60"
