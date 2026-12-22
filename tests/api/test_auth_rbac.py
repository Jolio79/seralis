"""Tests for Argon2id auth, TOTP 2FA, 3-role RBAC, Idempotency-Key, ZIP bomb guard & demo."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pyotp
from fastapi.testclient import TestClient

from seralis.api import AuditStore, AuthService, create_app

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"


def _build_client(tmp_path: Path) -> tuple[TestClient, str]:
    auth = AuthService(jwt_secret="unit-test-secret-key-32-bytes-min!")
    admin, _ = auth.create_user(
        username="admin", password="AdminPassword2026!", role="admin", enable_totp=True
    )
    auth.create_user(username="viewer", password="ViewerPassword2026!", role="viewer")
    app = create_app(auth_service=auth, audit_store=AuditStore(work_dir=tmp_path / "work"))
    assert admin.totp_secret is not None
    return TestClient(app), admin.totp_secret


def test_totp_2fa_rbac_idempotency_and_purge(tmp_path: Path) -> None:
    client, admin_totp_secret = _build_client(tmp_path)

    # 1. Health & unauthenticated rejection
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/audits").status_code == 401
    assert (
        client.get("/api/v1/audits", headers={"Authorization": "Bearer bad.token"}).status_code
        == 401
    )

    # 2. Admin login requires valid TOTP 2FA code
    r_no_totp = client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": "AdminPassword2026!"}
    )
    assert r_no_totp.status_code == 401

    r_bad_totp = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "AdminPassword2026!", "totp_code": "000000"},
    )
    assert r_bad_totp.status_code == 401

    valid_code = pyotp.TOTP(admin_totp_secret).now()
    r_admin = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "AdminPassword2026!", "totp_code": valid_code},
    )
    assert r_admin.status_code == 200
    admin_headers = {"Authorization": f"Bearer {r_admin.json()['access_token']}"}

    # 3. Viewer login succeeds for read-only, blocked (403) on upload and purge
    r_viewer = client.post(
        "/api/v1/auth/login", json={"username": "viewer", "password": "ViewerPassword2026!"}
    )
    assert r_viewer.status_code == 200
    viewer_headers = {"Authorization": f"Bearer {r_viewer.json()['access_token']}"}

    cfg_path = FIXTURES_DIR / "cisco_core_rtr.cfg"
    r_viewer_upload = client.post(
        "/api/v1/audits",
        files=[("files", (cfg_path.name, cfg_path.read_bytes(), "text/plain"))],
        headers=viewer_headers,
    )
    assert r_viewer_upload.status_code == 403

    # 4. Double POST with same Idempotency-Key returns exact same run_id (SG-09)
    idem_headers = {**admin_headers, "Idempotency-Key": "idem-upload-999"}
    r_first = client.post(
        "/api/v1/audits",
        files=[("files", (cfg_path.name, cfg_path.read_bytes(), "text/plain"))],
        headers=idem_headers,
    )
    r_second = client.post(
        "/api/v1/audits",
        files=[("files", (cfg_path.name, cfg_path.read_bytes(), "text/plain"))],
        headers=idem_headers,
    )
    assert r_first.status_code == 200 and r_second.status_code == 200
    run_id = r_first.json()["run_id"]
    assert r_second.json()["run_id"] == run_id

    # Viewer can read, cannot purge
    assert client.get(f"/api/v1/audits/{run_id}", headers=viewer_headers).status_code == 200
    assert client.post(f"/api/v1/audits/{run_id}/purge", headers=viewer_headers).status_code == 403

    # Admin purges cleanly and audit chain stays intact
    r_purge = client.post(f"/api/v1/audits/{run_id}/purge", headers=admin_headers)
    assert r_purge.status_code == 200
    assert len(r_purge.json()["files_purged"]) == 1

    chain_res = client.get("/api/v1/chain", headers=admin_headers)
    assert chain_res.status_code == 200
    assert chain_res.json()["intact"] is True


def test_zip_bomb_and_path_traversal_blocked_by_sg09(tmp_path: Path) -> None:
    client, admin_totp_secret = _build_client(tmp_path)
    code = pyotp.TOTP(admin_totp_secret).now()
    token = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "AdminPassword2026!", "totp_code": code},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Path traversal ZIP
    trav_buf = io.BytesIO()
    with zipfile.ZipFile(trav_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../etc/passwd.cfg", "hostname Evil\n")
    r_trav = client.post(
        "/api/v1/audits",
        files=[("files", ("bad.zip", trav_buf.getvalue(), "application/zip"))],
        headers=headers,
    )
    assert r_trav.status_code == 400
    assert r_trav.json()["guard_id"] == "SG-09"

    # 2. High-ratio ZIP bomb (highly compressible zeros)
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.cfg", b"A" * (512 * 1024))
    r_bomb = client.post(
        "/api/v1/audits",
        files=[("files", ("bomb.zip", bomb_buf.getvalue(), "application/zip"))],
        headers=headers,
    )
    assert r_bomb.status_code == 400
    assert r_bomb.json()["guard_id"] == "SG-09"


def test_public_zero_login_pqc_quick_check_and_rfc5737_demo(tmp_path: Path) -> None:
    client, _ = _build_client(tmp_path)

    r_pqc = client.post(
        "/api/v1/pqc/quick-check",
        json={"snippet": "SSH RSA-2048; TLS X25519MLKEM768 AES-256", "profile": "sensitive"},
    )
    assert r_pqc.status_code == 200
    assert r_pqc.json()["summary"]["profile"] == "sensitive"
    assert r_pqc.json()["summary"]["total_items"] >= 3

    r_demo = client.get("/api/v1/demo/rfc5737")
    assert r_demo.status_code == 200
    demo = r_demo.json()
    assert demo["before"]["summary"]["files_scanned"] == 5
    assert demo["after"]["summary"]["audit_findings_count"] == 0
    assert len(demo["before_configs"]) == 5
    assert len(demo["after_configs"]) == 5
