"""Dated PQC firmware readiness database loader & lookup (seralis-pqc-firmware-db)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel

from seralis.core.resources import resource_path

DEFAULT_FIRMWARE_DB_PATH = resource_path("config", "policies", "pqc_firmware_db.yaml")


class PqcFirmwareEntry(BaseModel):
    """One vendor/OS PQC readiness entry dated and sourced."""

    vendor: str
    os_family: str
    min_version_rfc8784_ppk: str
    min_version_rfc9370_mlkem: str
    ml_kem_ssh_status: str
    interim_mitigation: str
    source: str


class PqcFirmwareDatabase(BaseModel):
    """Complete dated PQC firmware readiness catalog."""

    schema_version: str = "1.0"
    reference: str
    verified_date: str
    entries: list[PqcFirmwareEntry]


@lru_cache(maxsize=4)
def load_pqc_firmware_db(path: Path | None = None) -> PqcFirmwareDatabase:
    """Load the dated YAML PQC firmware readiness matrix."""
    target = path or DEFAULT_FIRMWARE_DB_PATH
    raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    return PqcFirmwareDatabase.model_validate(raw)


def lookup_vendor_pqc_firmware(vendor: str, *, path: Path | None = None) -> list[PqcFirmwareEntry]:
    """Return matching PQC firmware readiness entries for a vendor name (case-insensitive)."""
    db = load_pqc_firmware_db(path)
    q = vendor.strip().lower()
    return [e for e in db.entries if q in e.vendor.lower() or q in e.os_family.lower()]
