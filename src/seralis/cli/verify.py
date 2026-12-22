"""Standalone offline verification & security subcommand handlers (SG-07)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from seralis.security import (
    AuditChain,
    KeyRing,
    VaultError,
    export_key_backup,
    generate_local_signing_identity,
    purge_run_vault,
    verify_pdf_pades,
    verify_purge_certificate,
)


def verify_deliverables(
    pdf_path: Path,
    *,
    chain_path: Path | None = None,
    purge_cert_path: Path | None = None,
    trusted_cert_pem: Path | None = None,
) -> tuple[bool, list[str]]:
    """Verify PDF PAdES signature, SHA-256 audit chain, and optional purge certificate offline."""
    messages: list[str] = []
    all_ok = True

    pdf_res = verify_pdf_pades(pdf_path, trusted_cert_pem=trusted_cert_pem)
    messages.append(f"[PDF/PAdES] {pdf_res.message}")
    if not pdf_res.ok:
        all_ok = False

    loaded_chain: AuditChain | None = None
    if chain_path is not None:
        loaded_chain = AuditChain.load(chain_path)
        chain_ok, chain_msg = loaded_chain.verify()
        messages.append(f"[AUDIT-CHAIN] {chain_msg}")
        if not chain_ok:
            all_ok = False

    if purge_cert_path is not None:
        purge_ok, purge_msg = verify_purge_certificate(purge_cert_path, chain=loaded_chain)
        messages.append(f"[PURGE-CERT] {purge_msg}")
        if not purge_ok:
            all_ok = False

    return all_ok, messages


def cmd_verify(args: argparse.Namespace) -> int:
    ok, messages = verify_deliverables(
        args.pdf,
        chain_path=args.chain,
        purge_cert_path=args.purge_cert,
        trusted_cert_pem=args.cert,
    )
    for line in messages:
        print(line)
    if ok:
        print("Seralis Verify: OK (all integrity checks passed).")
        return 0
    print("Seralis Verify: FAILED (integrity violation detected).", file=sys.stderr)
    return 4


def cmd_keygen(args: argparse.Namespace) -> int:
    info = generate_local_signing_identity(
        args.out_dir,
        common_name=args.cn,
        organization=args.org,
    )
    print(
        f"Seralis Local PKI Generated | key={info.key_pem_path} cert={info.cert_pem_path} "
        f"sha256={info.cert_sha256}"
    )
    return 0


def cmd_purge(args: argparse.Namespace) -> int:
    chain = AuditChain.load(args.chain) if args.chain.exists() else AuditChain()
    cert = purge_run_vault(
        args.vault_dir,
        run_id=args.run_id,
        chain=chain,
        actor_identity=args.actor,
        policy_ref=args.policy,
        cert_out=args.cert_out,
    )
    chain.save(args.chain)
    print(
        f"Seralis Purge OK | run_id={cert.run_id} files_purged={len(cert.files_purged)} "
        f"cert_hash={cert.certificate_hash}"
    )
    return 0


def cmd_backup_key(args: argparse.Namespace) -> int:
    try:
        ring = KeyRing.generate(version=args.kek_version)
        out = export_key_backup(ring, passphrase=args.passphrase, out_path=args.out)
    except VaultError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Seralis Master Key Backup OK | version={ring.active_version} out={out}")
    return 0


def register_verify_subparsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_ver = sub.add_parser("verify", help="Verify PDF PAdES, SHA-256 chain & purge cert offline.")
    p_ver.add_argument("pdf", type=Path, help="Signed PDF report path.")
    p_ver.add_argument("--chain", type=Path, default=None, help="Audit chain JSON path.")
    p_ver.add_argument("--purge-cert", type=Path, default=None, help="Purge certificate JSON.")
    p_ver.add_argument("--cert", type=Path, default=None, help="Trusted signer X.509 PEM.")

    p_kg = sub.add_parser("keygen", help="Generate a local ECDSA P-384 signing PKI (outside Git).")
    p_kg.add_argument("--out-dir", type=Path, required=True, help="Directory for key & cert PEM.")
    p_kg.add_argument("--cn", default="Seralis Local Audit Signer", help="Signer Common Name.")
    p_kg.add_argument("--org", default="Seralis Advisory", help="Organization Name.")

    p_prg = sub.add_parser("purge", help="Securely wipe temporary vault files & emit certificate.")
    p_prg.add_argument("vault_dir", type=Path, help="Vault root directory.")
    p_prg.add_argument("--run-id", required=True, help="Run ID subdirectory to purge.")
    p_prg.add_argument("--chain", type=Path, required=True, help="Audit chain JSON path.")
    p_prg.add_argument("--cert-out", type=Path, required=True, help="Purge certificate JSON out.")
    p_prg.add_argument("--actor", default="seralis-cli-local")
    p_prg.add_argument("--policy", default="ROE-OFFLINE-DEFAULT")

    p_bk = sub.add_parser("backup-key", help="Generate and export an encrypted master key backup.")
    p_bk.add_argument("--out", type=Path, required=True, help="Encrypted backup JSON output.")
    p_bk.add_argument("--passphrase", required=True, help="Backup passphrase (>= 12 chars).")
    p_bk.add_argument("--kek-version", default="v1", help="Initial KEK version tag.")
