"""Seralis security primitives: AES-256-GCM vault, SHA-256 audit chain, purge, PAdES."""

from __future__ import annotations

from seralis.security.audit_chain import AuditChain, AuditChainEntry
from seralis.security.pades_signer import (
    PadesSignatureInfo,
    PadesVerificationResult,
    SigningIdentityInfo,
    generate_local_signing_identity,
    sign_pdf_pades,
    verify_pdf_pades,
)
from seralis.security.purge import (
    PurgeCertificate,
    purge_run_vault,
    verify_purge_certificate,
)
from seralis.security.vault import (
    KeyRing,
    VaultEnvelope,
    VaultError,
    decrypt_artifact,
    encrypt_artifact,
    export_key_backup,
    restore_key_backup,
    store_encrypted_artifact,
)

__all__ = [
    "AuditChain",
    "AuditChainEntry",
    "KeyRing",
    "PadesSignatureInfo",
    "PadesVerificationResult",
    "PurgeCertificate",
    "SigningIdentityInfo",
    "VaultEnvelope",
    "VaultError",
    "decrypt_artifact",
    "encrypt_artifact",
    "export_key_backup",
    "generate_local_signing_identity",
    "purge_run_vault",
    "restore_key_backup",
    "sign_pdf_pades",
    "store_encrypted_artifact",
    "verify_pdf_pades",
    "verify_purge_certificate",
]
