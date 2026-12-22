"""Tests for AES-256-GCM vault, kek_version rotation, master key backup & attested purge."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from seralis.security import (
    AuditChain,
    KeyRing,
    VaultError,
    decrypt_artifact,
    encrypt_artifact,
    export_key_backup,
    purge_run_vault,
    restore_key_backup,
    store_encrypted_artifact,
    verify_purge_certificate,
)


def test_vault_aes256gcm_and_kek_version_rotation() -> None:
    ring = KeyRing.generate("v1")
    raw_v1 = b"hostname Core-Rtr-01\nip ssh version 2\n"
    env_v1 = encrypt_artifact(ring, raw_v1, artifact_name="core.cfg")
    assert env_v1.kek_version == "v1"
    assert decrypt_artifact(ring, env_v1) == raw_v1

    # Rotate to v2: old v1 envelopes must remain readable while new ones use v2.
    ring.rotate("v2")
    assert ring.active_version == "v2"
    raw_v2 = b"sysname Agg-Huawei-02\n"
    env_v2 = encrypt_artifact(ring, raw_v2, artifact_name="agg.cfg")
    assert env_v2.kek_version == "v2"
    assert decrypt_artifact(ring, env_v1) == raw_v1
    assert decrypt_artifact(ring, env_v2) == raw_v2

    # Tampering AAD metadata must fail decryption.
    tampered = env_v2.model_copy(update={"artifact_name": "other.cfg"})
    with pytest.raises(VaultError):
        decrypt_artifact(ring, tampered)


def test_master_key_offline_backup_and_restore(tmp_path: Path) -> None:
    ring = KeyRing.generate("v1")
    ring.rotate("v2")
    backup_file = tmp_path / "master_key_backup.json"

    with pytest.raises(VaultError):
        export_key_backup(ring, passphrase="short", out_path=backup_file)

    export_key_backup(ring, passphrase="Strong-Offline-Passphrase-2026!", out_path=backup_file)
    assert backup_file.exists()

    with pytest.raises(VaultError):
        restore_key_backup(backup_file, passphrase="Wrong-Offline-Passphrase-2026!")

    restored = restore_key_backup(backup_file, passphrase="Strong-Offline-Passphrase-2026!")
    assert restored.active_version == "v2"
    assert restored.versions == ("v1", "v2")
    assert restored.get_key("v1") == ring.get_key("v1")
    assert restored.get_key("v2") == ring.get_key("v2")


def test_attested_vault_purge_removes_all_files_and_verifies_certificate(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    ring = KeyRing.generate("v1")
    run_id = "run-2026-001"
    p1, _ = store_encrypted_artifact(
        vault_dir, ring, run_id=run_id, filename="cisco.cfg", plaintext=b"secret-cfg-1"
    )
    p2, _ = store_encrypted_artifact(
        vault_dir, ring, run_id=run_id, filename="huawei.cfg", plaintext=b"secret-cfg-2"
    )
    assert p1.exists() and p2.exists()

    chain = AuditChain()
    cert_path = tmp_path / "purge_cert.json"
    cert = purge_run_vault(vault_dir, run_id=run_id, chain=chain, cert_out=cert_path)

    assert not (vault_dir / run_id).exists()
    assert not p1.exists() and not p2.exists()
    assert len(cert.files_purged) == 2

    ok, msg = verify_purge_certificate(cert_path, chain=chain)
    assert ok, msg
    chain_ok, _ = chain.verify()
    assert chain_ok

    # Tampering purge certificate must be detected.
    tampered_data = json.loads(cert_path.read_text(encoding="utf-8"))
    tampered_data["files_purged"].append("fake.cfg")
    cert_path.write_text(json.dumps(tampered_data), encoding="utf-8")
    tampered_ok, _ = verify_purge_certificate(cert_path, chain=chain)
    assert not tampered_ok
