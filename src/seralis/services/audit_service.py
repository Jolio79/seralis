"""Shared CLI==API offline audit service and ZIP bomb protection (SG-06, SG-09)."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path, PurePosixPath

from seralis.anonymize import scrub_multivendor_text, verify_anonymized_text
from seralis.audit_l2l3 import analyze_l2l3_architecture
from seralis.core.errors import GuardViolationError
from seralis.domain import AdapterNotFoundError, AdapterRegistry, AdapterResult, ParseContext
from seralis.pqc import PqcProfile
from seralis.reporting import AuditRunReport, SkippedFile, build_report

SUPPORTED_SUFFIXES = frozenset({".cfg", ".conf", ".txt", ".rsc", ".manifest"})
MAX_ZIP_FILES = 100
MAX_ZIP_UNCOMPRESSED_BYTES = 20 * 1024 * 1024  # 20 MiB
MAX_ZIP_COMPRESSION_RATIO = 50


def decode_artifact_bytes(data: bytes) -> tuple[str, str]:
    """Decode raw config bytes without silently dropping bytes (UTF-8 first, Latin-1 fallback)."""
    try:
        return data.decode("utf-8-sig"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1 (fallback, not valid UTF-8)"


def extract_safe_zip(
    zip_bytes: bytes,
    *,
    max_files: int = MAX_ZIP_FILES,
    max_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
    max_ratio: int = MAX_ZIP_COMPRESSION_RATIO,
) -> dict[str, bytes]:
    """Extract config files from a ZIP archive while blocking ZIP bombs & traversal (SG-09)."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as exc:
        raise GuardViolationError("SG-09", f"Invalid or damaged ZIP archive: {exc}") from exc

    extracted: dict[str, bytes] = {}
    total_size = 0

    with zf:
        infos = [info for info in zf.infolist() if not info.is_dir()]
        if len(infos) > max_files:
            raise GuardViolationError(
                "SG-09",
                f"Archive rejected: {len(infos)} files, over the limit of {max_files}.",
            )

        for info in infos:
            normalized = PurePosixPath(info.filename.replace("\\", "/"))
            if normalized.is_absolute() or ".." in normalized.parts:
                raise GuardViolationError(
                    "SG-09",
                    f"Archive rejected: path traversal attempt ({info.filename}).",
                )

            if info.file_size > max_uncompressed_bytes:
                raise GuardViolationError(
                    "SG-09",
                    f"Archive rejected: file '{info.filename}' is over the size limit.",
                )

            compressed = max(info.compress_size, 1)
            if info.file_size > 1024 and (info.file_size / compressed) > max_ratio:
                raise GuardViolationError(
                    "SG-09",
                    f"Archive rejected: suspected ZIP bomb in '{info.filename}'.",
                )

            data = zf.read(info)
            total_size += len(data)
            if total_size > max_uncompressed_bytes:
                raise GuardViolationError(
                    "SG-09",
                    "Archive rejected: total uncompressed size is over the limit.",
                )

            suffix = Path(normalized.name).suffix.lower()
            if suffix in SUPPORTED_SUFFIXES:
                extracted[normalized.name] = data

    return extracted


def audit_files_in_memory(
    files: dict[str, bytes],
    *,
    actor_identity: str = "seralis-cli-local",
    policy_ref: str = "ROE-OFFLINE-DEFAULT",
    target_path: str = "<in-memory>",
    pqc_profile: PqcProfile = "standard",
    anonymize_before_audit: bool = False,
    sensitive_words: list[str] | None = None,
    registry: AdapterRegistry | None = None,
) -> AuditRunReport:
    """Single canonical audit pipeline shared identically by CLI and FastAPI (SG-06)."""
    reg = registry
    if reg is None:
        reg = AdapterRegistry()
        reg.discover_entrypoints()

    results: list[AdapterResult] = []
    skipped: list[SkippedFile] = []

    for filename in sorted(files.keys()):
        raw, encoding = decode_artifact_bytes(files[filename])
        if anonymize_before_audit:
            raw, _, _, _ = scrub_multivendor_text(
                raw, salt="seralis-api-anon-v1", sensitive_words=sensitive_words
            )
            verify_anonymized_text(raw, sensitive_words=sensitive_words, filename=filename)

        extra: dict[str, str] = {"pqc_profile": pqc_profile}
        if encoding != "utf-8":
            extra["encoding"] = encoding
        ctx = ParseContext(
            actor_identity=actor_identity,
            policy_ref=policy_ref,
            filename=filename,
            extra=extra,
        )
        try:
            parsed = reg.parse_auto(raw, context=ctx)
            if parsed.assets:
                primary = parsed.assets[0]
                l2l3_findings = analyze_l2l3_architecture(
                    raw,
                    asset_external_id=primary.external_id,
                    vendor=primary.vendor or "Generic",
                )
                if l2l3_findings:
                    parsed = parsed.model_copy(
                        update={"audit_findings": [*parsed.audit_findings, *l2l3_findings]}
                    )
            results.append(parsed)
        except AdapterNotFoundError as exc:
            skipped.append(SkippedFile(filename=filename, reason=str(exc)))

    return build_report(
        actor_identity=actor_identity,
        policy_ref=policy_ref,
        target_path=target_path,
        results=results,
        skipped=skipped,
        pqc_profile=pqc_profile,
    )
