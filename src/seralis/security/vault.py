"""Local AES-256-GCM encrypted artifact vault with kek_version rotation and offline key backup."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from pydantic import BaseModel

from seralis.core.clock import utc_iso
from seralis.core.errors import SeralisError
from seralis.domain import compute_sha256

_PBKDF2_ITERATIONS = 600_000


class VaultError(SeralisError):
    """Raised when vault encryption, decryption, or key backup restoration fails."""


class VaultEnvelope(BaseModel):
    schema_version: str = "1.0"
    alg: str = "AES-256-GCM"
    kek_version: str
    artifact_name: str
    plaintext_sha256: str
    nonce_b64: str
    ciphertext_b64: str
    created_at_utc: str


class KeyRing:
    """In-memory versioned AES-256 key ring supporting non-destructive kek_version rotation."""

    def __init__(self, keys: dict[str, bytes], active_version: str) -> None:
        if active_version not in keys:
            raise VaultError(f"Active kek_version '{active_version}' not found in keyring.")
        for ver, raw in keys.items():
            if len(raw) != 32:
                raise VaultError(f"Key '{ver}' must be exactly 32 bytes (AES-256).")
        self._keys = dict(keys)
        self._active_version = active_version

    @classmethod
    def generate(cls, version: str = "v1") -> KeyRing:
        return cls({version: os.urandom(32)}, active_version=version)

    @property
    def active_version(self) -> str:
        return self._active_version

    @property
    def versions(self) -> tuple[str, ...]:
        return tuple(sorted(self._keys.keys()))

    def rotate(self, new_version: str, new_key: bytes | None = None) -> None:
        if new_version in self._keys:
            raise VaultError(f"kek_version '{new_version}' already exists in keyring.")
        raw = new_key if new_key is not None else os.urandom(32)
        if len(raw) != 32:
            raise VaultError("Rotated key must be exactly 32 bytes (AES-256).")
        self._keys[new_version] = raw
        self._active_version = new_version

    def get_key(self, version: str) -> bytes:
        if version not in self._keys:
            raise VaultError(f"Unknown kek_version '{version}' in keyring.")
        return self._keys[version]

    def export_raw_map(self) -> dict[str, str]:
        return {ver: base64.b64encode(raw).decode("ascii") for ver, raw in self._keys.items()}


def _aad_bytes(kek_version: str, artifact_name: str, plaintext_sha256: str) -> bytes:
    return f"seralis-vault-v1|{kek_version}|{artifact_name}|{plaintext_sha256}".encode()


def encrypt_artifact(
    keyring: KeyRing,
    plaintext: bytes,
    *,
    artifact_name: str,
) -> VaultEnvelope:
    """Encrypt raw bytes using the active AES-256-GCM key and bind metadata via AAD."""
    ver = keyring.active_version
    key = keyring.get_key(ver)
    digest = compute_sha256(plaintext)
    nonce = os.urandom(12)
    aad = _aad_bytes(ver, artifact_name, digest)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return VaultEnvelope(
        kek_version=ver,
        artifact_name=artifact_name,
        plaintext_sha256=digest,
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        created_at_utc=utc_iso(),
    )


def decrypt_artifact(keyring: KeyRing, envelope: VaultEnvelope) -> bytes:
    """Decrypt and verify integrity of a VaultEnvelope across any known kek_version."""
    key = keyring.get_key(envelope.kek_version)
    nonce = base64.b64decode(envelope.nonce_b64)
    ciphertext = base64.b64decode(envelope.ciphertext_b64)
    aad = _aad_bytes(envelope.kek_version, envelope.artifact_name, envelope.plaintext_sha256)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise VaultError(f"Decryption failed for '{envelope.artifact_name}': {exc}") from exc
    if compute_sha256(plaintext) != envelope.plaintext_sha256:
        raise VaultError(f"SHA-256 mismatch after decrypting '{envelope.artifact_name}'.")
    return plaintext


def store_encrypted_artifact(
    vault_dir: Path,
    keyring: KeyRing,
    *,
    run_id: str,
    filename: str,
    plaintext: bytes,
) -> tuple[Path, VaultEnvelope]:
    """Encrypt and write an artifact under vault_dir/<run_id>/<filename>.enc.json."""
    envelope = encrypt_artifact(keyring, plaintext, artifact_name=filename)
    run_dir = vault_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(filename).name
    out_path = run_dir / f"{safe_name}.enc.json"
    out_path.write_text(envelope.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return out_path, envelope


def _derive_backup_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def export_key_backup(keyring: KeyRing, *, passphrase: str, out_path: Path) -> Path:
    """Export an offline passphrase-encrypted JSON backup of the full versioned KeyRing."""
    if len(passphrase) < 12:
        raise VaultError("Backup passphrase must be at least 12 characters long.")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    wrap_key = _derive_backup_key(passphrase, salt, _PBKDF2_ITERATIONS)
    inner = json.dumps(
        {"active_version": keyring.active_version, "keys": keyring.export_raw_map()},
        sort_keys=True,
    ).encode("utf-8")
    aad = b"seralis-master-key-backup-v1"
    ciphertext = AESGCM(wrap_key).encrypt(nonce, inner, aad)
    payload = {
        "schema_version": "1.0",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": _PBKDF2_ITERATIONS,
        "cipher": "AES-256-GCM",
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "created_at_utc": utc_iso(),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_path


def restore_key_backup(backup_path: Path, *, passphrase: str) -> KeyRing:
    """Restore a versioned KeyRing from an offline passphrase-encrypted backup file."""
    payload = json.loads(backup_path.read_text(encoding="utf-8"))
    salt = base64.b64decode(payload["salt_b64"])
    nonce = base64.b64decode(payload["nonce_b64"])
    ciphertext = base64.b64decode(payload["ciphertext_b64"])
    iterations = int(payload["iterations"])
    wrap_key = _derive_backup_key(passphrase, salt, iterations)
    try:
        raw_inner = AESGCM(wrap_key).decrypt(nonce, ciphertext, b"seralis-master-key-backup-v1")
    except Exception as exc:
        raise VaultError(
            "Unable to decrypt master key backup (wrong passphrase or tamper)."
        ) from exc
    decoded = json.loads(raw_inner.decode("utf-8"))
    keys = {ver: base64.b64decode(b64) for ver, b64 in decoded["keys"].items()}
    return KeyRing(keys=keys, active_version=str(decoded["active_version"]))
