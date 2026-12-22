"""Attested post-mission purge of temporary audit artifacts (SG-07)."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from seralis.core.clock import utc_iso
from seralis.core.ids import new_uuid7
from seralis.domain import compute_sha256
from seralis.security.audit_chain import AuditChain


class PurgeCertificate(BaseModel):
    certificate_id: str
    run_id: str
    purged_at_utc: str
    actor_identity: str
    policy_ref: str
    files_purged: list[str] = Field(default_factory=list)
    purged_file_hashes: dict[str, str] = Field(default_factory=dict)
    chain_tip_hash: str
    sig_alg: str = "sha256-purge-cert-v1"
    schema_version: str = "1.0"
    certificate_hash: str


def _compute_certificate_hash(payload: dict[str, object]) -> str:
    canonical = json.dumps(payload, sort_keys=True)
    return compute_sha256(canonical)


def _secure_overwrite_and_unlink(path: Path) -> None:
    size = path.stat().st_size
    if size > 0:
        with path.open("r+b") as fh:
            fh.write(b"\x00" * size)
            fh.flush()
    path.unlink()


def purge_run_vault(
    vault_dir: Path,
    *,
    run_id: str,
    chain: AuditChain,
    actor_identity: str = "seralis-cli-local",
    policy_ref: str = "ROE-OFFLINE-DEFAULT",
    cert_out: Path | None = None,
) -> PurgeCertificate:
    """Securely wipe all artifacts under vault_dir/<run_id> and emit a verifiable certificate."""
    run_dir = vault_dir / run_id
    files_purged: list[str] = []
    purged_hashes: dict[str, str] = {}

    if run_dir.exists():
        for filepath in sorted(p for p in run_dir.rglob("*") if p.is_file()):
            rel = filepath.relative_to(run_dir).as_posix()
            purged_hashes[rel] = compute_sha256(filepath.read_bytes())
            _secure_overwrite_and_unlink(filepath)
            files_purged.append(rel)
        # Clean empty subdirectories bottom-up.
        for subdir in sorted(
            (p for p in run_dir.rglob("*") if p.is_dir()),
            key=lambda p: len(p.parts),
            reverse=True,
        ):
            subdir.rmdir()
        run_dir.rmdir()

    if run_dir.exists():
        raise RuntimeError(f"Purge verification failed: directory still exists ({run_dir}).")

    purge_digest = compute_sha256(json.dumps(purged_hashes, sort_keys=True))
    entry = chain.append(
        actor_identity=actor_identity,
        policy_ref=policy_ref,
        action_type="vault_purge",
        target_ref=run_id,
        outcome="allowed",
        evidence_hash=purge_digest,
        details={"files_purged_count": len(files_purged)},
    )

    cert_id = str(new_uuid7())
    purged_at = utc_iso()
    body: dict[str, object] = {
        "certificate_id": cert_id,
        "run_id": run_id,
        "purged_at_utc": purged_at,
        "actor_identity": actor_identity,
        "policy_ref": policy_ref,
        "files_purged": files_purged,
        "purged_file_hashes": purged_hashes,
        "chain_tip_hash": entry.entry_hash,
        "sig_alg": "sha256-purge-cert-v1",
        "schema_version": "1.0",
    }
    cert_hash = _compute_certificate_hash(body)
    cert = PurgeCertificate(
        certificate_id=cert_id,
        run_id=run_id,
        purged_at_utc=purged_at,
        actor_identity=actor_identity,
        policy_ref=policy_ref,
        files_purged=files_purged,
        purged_file_hashes=purged_hashes,
        chain_tip_hash=entry.entry_hash,
        certificate_hash=cert_hash,
    )
    if cert_out is not None:
        cert_out.parent.mkdir(parents=True, exist_ok=True)
        cert_out.write_text(cert.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return cert


def verify_purge_certificate(
    cert_path: Path,
    *,
    chain: AuditChain | None = None,
) -> tuple[bool, str]:
    """Verify integrity of a PurgeCertificate JSON and optionally cross-check AuditChain."""
    cert = PurgeCertificate.model_validate_json(cert_path.read_text(encoding="utf-8"))
    body: dict[str, object] = {
        "certificate_id": cert.certificate_id,
        "run_id": cert.run_id,
        "purged_at_utc": cert.purged_at_utc,
        "actor_identity": cert.actor_identity,
        "policy_ref": cert.policy_ref,
        "files_purged": cert.files_purged,
        "purged_file_hashes": cert.purged_file_hashes,
        "chain_tip_hash": cert.chain_tip_hash,
        "sig_alg": cert.sig_alg,
        "schema_version": cert.schema_version,
    }
    recomputed = _compute_certificate_hash(body)
    if recomputed != cert.certificate_hash:
        return False, "Purge certificate tampered: certificate_hash mismatch."
    if chain is not None:
        hashes = {e.entry_hash for e in chain.entries}
        if cert.chain_tip_hash not in hashes:
            return False, "Purge certificate chain_tip_hash not found in supplied audit chain."
    return True, f"Purge certificate valid (run_id={cert.run_id}, files={len(cert.files_purged)})."
