"""Append-only SHA-256 chained audit log with offline integrity verification (SG-07)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from seralis.core.clock import utc_iso
from seralis.core.ids import new_uuid7
from seralis.domain import IpoeOutcome, compute_sha256


class AuditChainEntry(BaseModel):
    id: str
    event_time_utc: str
    actor_identity: str
    policy_ref: str
    action_type: str
    target_ref: str | None = None
    outcome: IpoeOutcome
    evidence_hash: str
    prev_hash: str | None = None
    entry_hash: str
    sig_alg: str = "sha256-chain-v1"
    schema_version: str = "1.0"
    details: dict[str, Any] = Field(default_factory=dict)


def _compute_entry_hash(
    *,
    entry_id: str,
    prev_hash: str | None,
    event_time_utc: str,
    actor_identity: str,
    policy_ref: str,
    action_type: str,
    target_ref: str | None,
    outcome: str,
    evidence_hash: str,
    sig_alg: str,
    schema_version: str,
) -> str:
    canonical = json.dumps(
        {
            "id": entry_id,
            "prev_hash": prev_hash,
            "event_time_utc": event_time_utc,
            "actor_identity": actor_identity,
            "policy_ref": policy_ref,
            "action_type": action_type,
            "target_ref": target_ref,
            "outcome": outcome,
            "evidence_hash": evidence_hash,
            "sig_alg": sig_alg,
            "schema_version": schema_version,
        },
        sort_keys=True,
    )
    return compute_sha256(canonical)


class AuditChain:
    """In-memory and JSON-serializable append-only SHA-256 chain of custody (SG-07)."""

    def __init__(self, entries: list[AuditChainEntry] | None = None) -> None:
        self._entries: list[AuditChainEntry] = list(entries or [])

    @property
    def entries(self) -> list[AuditChainEntry]:
        return list(self._entries)

    @property
    def tip_hash(self) -> str | None:
        return self._entries[-1].entry_hash if self._entries else None

    def append(
        self,
        *,
        actor_identity: str,
        policy_ref: str,
        action_type: str,
        outcome: IpoeOutcome,
        evidence_hash: str,
        target_ref: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditChainEntry:
        entry_id = str(new_uuid7())
        ts = utc_iso()
        prev = self.tip_hash
        sig_alg = "sha256-chain-v1"
        schema_version = "1.0"
        entry_hash = _compute_entry_hash(
            entry_id=entry_id,
            prev_hash=prev,
            event_time_utc=ts,
            actor_identity=actor_identity,
            policy_ref=policy_ref,
            action_type=action_type,
            target_ref=target_ref,
            outcome=outcome,
            evidence_hash=evidence_hash,
            sig_alg=sig_alg,
            schema_version=schema_version,
        )
        entry = AuditChainEntry(
            id=entry_id,
            event_time_utc=ts,
            actor_identity=actor_identity,
            policy_ref=policy_ref,
            action_type=action_type,
            target_ref=target_ref,
            outcome=outcome,
            evidence_hash=evidence_hash,
            prev_hash=prev,
            entry_hash=entry_hash,
            sig_alg=sig_alg,
            schema_version=schema_version,
            details=details or {},
        )
        self._entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, str]:
        """Verify linkage and SHA-256 hash of every entry from genesis to tip."""
        if not self._entries:
            return False, "[SG-07] Audit chain is empty."
        expected_prev: str | None = None
        for idx, entry in enumerate(self._entries):
            if entry.prev_hash != expected_prev:
                return (
                    False,
                    f"[SG-07] Chain break at entry #{idx} ({entry.id}): "
                    f"expected prev_hash={expected_prev}, got {entry.prev_hash}.",
                )
            recomputed = _compute_entry_hash(
                entry_id=entry.id,
                prev_hash=entry.prev_hash,
                event_time_utc=entry.event_time_utc,
                actor_identity=entry.actor_identity,
                policy_ref=entry.policy_ref,
                action_type=entry.action_type,
                target_ref=entry.target_ref,
                outcome=entry.outcome,
                evidence_hash=entry.evidence_hash,
                sig_alg=entry.sig_alg,
                schema_version=entry.schema_version,
            )
            if recomputed != entry.entry_hash:
                return (
                    False,
                    f"[SG-07] Tampered entry #{idx} ({entry.id}): "
                    f"stored hash {entry.entry_hash} != recomputed {recomputed}.",
                )
            expected_prev = entry.entry_hash
        return True, f"Audit chain intact ({len(self._entries)} entries, tip={expected_prev})."

    def save(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": "1.0",
            "sig_alg": "sha256-chain-v1",
            "tip_hash": self.tip_hash,
            "entries": [e.model_dump(mode="json") for e in self._entries],
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: Path) -> AuditChain:
        raw = json.loads(path.read_text(encoding="utf-8"))
        entries = [AuditChainEntry.model_validate(item) for item in raw.get("entries", [])]
        return cls(entries)
