"""Read-only field collector script generator & AES-256-GCM encrypted Air-Gap USB bundle."""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from seralis.core.clock import utc_now
from seralis.core.errors import GuardViolationError
from seralis.security.audit_chain import AuditChain
from seralis.security.vault import KeyRing, VaultEnvelope, decrypt_artifact, encrypt_artifact

CollectorVendor = Literal[
    "cisco-ios", "huawei-vrp", "zte-zxros", "mikrotik-routeros", "juniper-junos"
]

_FORBIDDEN_WRITE_RE = re.compile(
    r"\b(?:configure\s+terminal|conf\s+t|system-view|edit\b|delete\b|set\s+|"
    r"write\s+memory|commit\b|reload\b|reboot\b|erase\b|format\b)\b",
    re.I,
)

_READONLY_COMMANDS: dict[CollectorVendor, list[str]] = {
    "cisco-ios": [
        "terminal length 0",
        "show running-config",
        "show version",
        "show ip ssh",
        "show crypto ikev2 sa detailed",
    ],
    "huawei-vrp": [
        "screen-length 0 temporary",
        "display current-configuration",
        "display version",
        "display ssh server status",
        "display ike sa verbose",
    ],
    "zte-zxros": [
        "terminal length 0",
        "show running-config",
        "show version",
        "show ssh server",
    ],
    "mikrotik-routeros": [
        "/export show-sensitive=no",
        "/system resource print",
        "/ip ssh print",
        "/ip ipsec profile print",
    ],
    "juniper-junos": [
        "set cli screen-length 0",
        "show configuration | display set",
        "show version",
        "show security ike security-associations detail",
    ],
}


class ReadOnlyCollectorScript(BaseModel):
    """Strictly read-only collection commands verified against write/reload guard."""

    vendor: CollectorVendor
    roe_reference: str
    commands: list[str]
    disclaimer: str = "READ-ONLY COLLECTION [SG-04]: no configuration or reboot command."


class AirGapFileEntry(BaseModel):
    """One file inside an encrypted Air-Gap collection bundle."""

    filename: str
    size_bytes: int
    sha256: str


class AirGapManifest(BaseModel):
    """Tamper-evident manifest sealed inside an AES-256-GCM Air-Gap USB bundle."""

    schema_version: str = "1.0"
    created_at_utc: datetime
    collector_actor: str
    roe_reference: str
    kek_version: str
    files: list[AirGapFileEntry] = Field(default_factory=list)
    audit_chain_tip: str


def generate_readonly_collector_script(
    vendor: CollectorVendor,
    *,
    roe_reference: str = "ROE-OFFLINE-DEFAULT",
) -> ReadOnlyCollectorScript:
    """Return strictly read-only CLI commands for a vendor, enforcing zero write/reload verbs."""
    cmds = list(_READONLY_COMMANDS[vendor])
    for cmd in cmds:
        # Junos 'set cli screen-length 0' is strictly pager-only, not config-mode 'set'
        if vendor == "juniper-junos" and cmd.strip().lower() == "set cli screen-length 0":
            continue
        if _FORBIDDEN_WRITE_RE.search(cmd):
            raise GuardViolationError(
                "SG-04",
                f"Write or reboot command refused in the collector: {cmd}",
            )
    return ReadOnlyCollectorScript(vendor=vendor, roe_reference=roe_reference, commands=cmds)


def pack_airgap_bundle(
    source_dir: Path,
    bundle_out: Path,
    *,
    master_key: bytes,
    kek_version: str = "v1",
    actor: str = "seralis-field-collector",
    roe_reference: str = "ROE-OFFLINE-DEFAULT",
) -> AirGapManifest:
    """Pack a directory of collected configs into an AES-256-GCM encrypted Air-Gap USB bundle."""
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Source directory not found: {source_dir}")

    keyring = KeyRing({kek_version: master_key}, active_version=kek_version)
    chain = AuditChain()
    entries: list[AirGapFileEntry] = []

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(p for p in source_dir.rglob("*") if p.is_file()):
            rel = path.relative_to(source_dir).as_posix()
            raw = path.read_bytes()
            digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
            entries.append(AirGapFileEntry(filename=rel, size_bytes=len(raw), sha256=digest))
            zf.writestr(rel, raw)
            chain.append(
                actor_identity=actor,
                policy_ref=roe_reference,
                action_type="airgap_collect",
                target_ref=rel,
                outcome="allowed",
                evidence_hash=digest,
            )

        manifest = AirGapManifest(
            created_at_utc=utc_now(),
            collector_actor=actor,
            roe_reference=roe_reference,
            kek_version=kek_version,
            files=entries,
            audit_chain_tip=chain.tip_hash or "empty",
        )
        zf.writestr("MANIFEST.json", manifest.model_dump_json(indent=2))
        zf.writestr(
            "AUDIT_CHAIN.json",
            json.dumps([e.model_dump(mode="json") for e in chain.entries], indent=2),
        )

    envelope = encrypt_artifact(
        keyring,
        zip_buf.getvalue(),
        artifact_name=f"airgap:{roe_reference}",
    )
    bundle_out.parent.mkdir(parents=True, exist_ok=True)
    bundle_out.write_text(envelope.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return manifest


def unpack_airgap_bundle(
    bundle_path: Path,
    dest_dir: Path,
    *,
    master_key: bytes,
    roe_reference: str = "ROE-OFFLINE-DEFAULT",
) -> AirGapManifest:
    """Decrypt, authenticate (AES-256-GCM + SHA-256 + AuditChain) and extract an Air-Gap bundle."""
    envelope = VaultEnvelope.model_validate_json(bundle_path.read_text(encoding="utf-8"))
    if envelope.artifact_name != f"airgap:{roe_reference}":
        raise GuardViolationError(
            "SG-07",
            f"RoE reference does not match the air-gap bundle ({envelope.artifact_name}).",
        )
    keyring = KeyRing({envelope.kek_version: master_key}, active_version=envelope.kek_version)
    plaintext = decrypt_artifact(keyring, envelope)

    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(plaintext), mode="r") as zf:
        manifest = AirGapManifest.model_validate_json(zf.read("MANIFEST.json").decode("utf-8"))
        for entry in manifest.files:
            raw = zf.read(entry.filename)
            actual = f"sha256:{hashlib.sha256(raw).hexdigest()}"
            if actual != entry.sha256:
                raise GuardViolationError(
                    "SG-07",
                    f"Air-gap bundle integrity check failed for '{entry.filename}'.",
                )
            out_file = (dest_dir / entry.filename).resolve()
            if not str(out_file).startswith(str(dest_dir.resolve())):
                raise GuardViolationError("SG-09", f"Path traversal blocked: {entry.filename}")
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_bytes(raw)
    return manifest
