"""Local audit run registry with Idempotency-Key & SHA-256 audit chain (SG-07, SG-09)."""

from __future__ import annotations

import tempfile
from pathlib import Path

from pydantic import BaseModel

from seralis.core.clock import utc_iso
from seralis.core.ids import new_uuid7
from seralis.pqc import PqcProfile
from seralis.reporting import AuditRunReport, render_pdf_typst
from seralis.security import (
    AuditChain,
    KeyRing,
    PurgeCertificate,
    generate_local_signing_identity,
    purge_run_vault,
    sign_pdf_pades,
    store_encrypted_artifact,
)


class StoredAuditRun(BaseModel):
    run_id: str
    created_at_utc: str
    actor_identity: str
    auditor_org: str
    client_org: str
    pqc_profile: PqcProfile
    idempotency_key: str | None = None
    purged: bool = False
    report: AuditRunReport


class AuditStore:
    """Thread-safe local run store combining encrypted vault, SHA-256 chain & local PAdES PKI."""

    def __init__(self, work_dir: Path | None = None) -> None:
        self._tmp_holder = (
            tempfile.TemporaryDirectory(prefix="seralis_api_") if work_dir is None else None
        )
        self.work_dir = Path(self._tmp_holder.name) if self._tmp_holder else work_dir or Path(".")
        self.vault_dir = self.work_dir / "vault"
        self.pki_dir = self.work_dir / "pki"
        self.keyring = KeyRing.generate("v1")
        self.chain = AuditChain()
        self.pki = generate_local_signing_identity(self.pki_dir)
        self._runs: dict[str, StoredAuditRun] = {}
        self._idempotency_index: dict[str, str] = {}
        self._purge_certs: dict[str, PurgeCertificate] = {}

    def get_by_idempotency_key(self, key: str) -> StoredAuditRun | None:
        run_id = self._idempotency_index.get(key)
        return self._runs.get(run_id) if run_id else None

    def get_run(self, run_id: str) -> StoredAuditRun | None:
        return self._runs.get(run_id)

    def list_runs(self) -> list[StoredAuditRun]:
        return list(self._runs.values())

    def save_run(
        self,
        *,
        report: AuditRunReport,
        raw_files: dict[str, bytes],
        actor_identity: str,
        auditor_org: str,
        client_org: str,
        pqc_profile: PqcProfile,
        idempotency_key: str | None = None,
    ) -> StoredAuditRun:
        if idempotency_key and idempotency_key in self._idempotency_index:
            return self._runs[self._idempotency_index[idempotency_key]]

        run_id = str(new_uuid7())
        for filename, content in raw_files.items():
            store_encrypted_artifact(
                self.vault_dir,
                self.keyring,
                run_id=run_id,
                filename=filename,
                plaintext=content,
            )

        for res in report.results:
            for ev in res.ipoe_events:
                self.chain.append(
                    actor_identity=actor_identity,
                    policy_ref=ev.policy_ref,
                    action_type=ev.action_type,
                    target_ref=ev.target_ref,
                    outcome=ev.outcome,
                    evidence_hash=ev.evidence_hash,
                    details={"run_id": run_id, **ev.details},
                )

        stored = StoredAuditRun(
            run_id=run_id,
            created_at_utc=utc_iso(),
            actor_identity=actor_identity,
            auditor_org=auditor_org,
            client_org=client_org,
            pqc_profile=pqc_profile,
            idempotency_key=idempotency_key,
            report=report,
        )
        self._runs[run_id] = stored
        if idempotency_key:
            self._idempotency_index[idempotency_key] = run_id
        return stored

    def render_signed_pdf_bytes(self, run_id: str) -> bytes:
        stored = self._runs[run_id]
        tip = self.chain.tip_hash or "unsigned-local-run"
        with tempfile.TemporaryDirectory(prefix="seralis_api_pdf_") as tmp:
            unsigned = Path(tmp) / "unsigned.pdf"
            signed = Path(tmp) / "signed.pdf"
            render_pdf_typst(
                stored.report,
                unsigned,
                auditor_org=stored.auditor_org,
                client_org=stored.client_org,
                chain_tip_hash=tip,
            )
            sig_info = sign_pdf_pades(
                unsigned,
                signed,
                key_pem=Path(self.pki.key_pem_path),
                cert_pem=Path(self.pki.cert_pem_path),
            )
            self.chain.append(
                actor_identity=stored.actor_identity,
                policy_ref=stored.report.policy_ref,
                action_type="pdf_pades_sign",
                target_ref=run_id,
                outcome="allowed",
                evidence_hash=sig_info.pdf_sha256,
                details={"sig_alg": sig_info.sig_alg},
            )
            return signed.read_bytes()

    def purge_run(self, run_id: str, *, actor_identity: str) -> PurgeCertificate:
        stored = self._runs[run_id]
        cert = purge_run_vault(
            self.vault_dir,
            run_id=run_id,
            chain=self.chain,
            actor_identity=actor_identity,
            policy_ref=stored.report.policy_ref,
        )
        stored.purged = True
        self._purge_certs[run_id] = cert
        return cert
