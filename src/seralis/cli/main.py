"""Command-line interface for Seralis offline audits, PQC checks, PDF signing & verify."""

from __future__ import annotations

import argparse
import io
import json
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from seralis import __version__
from seralis.anonymize import anonymize_path
from seralis.cli.ops import (
    cmd_ai_surface_scan,
    cmd_collect_pack,
    cmd_collect_script,
    cmd_collect_unpack,
    cmd_ike_decode,
    cmd_netgraph_analyze,
    cmd_pqc_firmware,
    cmd_vendors,
    cmd_x509_scan,
    register_ops_subparsers,
)
from seralis.cli.registry import EXTENSION_HANDLERS, register_extension_subparsers
from seralis.cli.summary import format_quantum_table
from seralis.cli.verify import (
    cmd_backup_key,
    cmd_keygen,
    cmd_purge,
    cmd_verify,
    register_verify_subparsers,
)
from seralis.core.errors import GuardViolationError, MissingDatabaseUrlError
from seralis.diff import compare_reports, write_diff_reports
from seralis.domain import AdapterRegistry
from seralis.exports import write_cyclonedx_cbom, write_sarif_report
from seralis.infrastructure import DB_URL_ENV, PostgresStore
from seralis.pqc import PqcProfile, compute_pqc_score, quick_check_snippet
from seralis.reporting import (
    AuditRunReport,
    render_pdf_typst,
    write_reports,
)
from seralis.security import AuditChain, sign_pdf_pades
from seralis.services import SUPPORTED_SUFFIXES, audit_files_in_memory, decode_artifact_bytes

_SUBCOMMANDS = frozenset(
    {
        "audit",
        "anonymize",
        "diff",
        "pqc-check",
        "verify",
        "purge",
        "keygen",
        "backup-key",
        "ike-decode",
        "x509-scan",
        "collect-script",
        "collect-pack",
        "collect-unpack",
        "pqc-firmware",
        "ai-surface-scan",
        "vendors",
        "netgraph-analyze",
        *EXTENSION_HANDLERS,
    }
)


def collect_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(
            p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in SUPPORTED_SUFFIXES
        )
    raise FileNotFoundError(f"Target path does not exist: {target}")


def read_artifact(path: Path) -> tuple[str, str]:
    """Decode an export without silently dropping bytes (UTF-8 first, Latin-1 fallback)."""
    return decode_artifact_bytes(path.read_bytes())


def run_audit_path(
    target: Path,
    *,
    actor_identity: str = "seralis-cli-local",
    policy_ref: str = "ROE-OFFLINE-DEFAULT",
    pqc_profile: PqcProfile = "standard",
    registry: AdapterRegistry | None = None,
) -> AuditRunReport:
    files = {filepath.name: filepath.read_bytes() for filepath in collect_target_files(target)}
    return audit_files_in_memory(
        files,
        actor_identity=actor_identity,
        policy_ref=policy_ref,
        target_path=str(target),
        pqc_profile=pqc_profile,
        registry=registry,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seralis",
        description="Seralis offline multi-vendor security & PQC audit CLI.",
    )
    parser.add_argument("--version", action="version", version=f"seralis {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run offline multi-vendor security & PQC audit.")
    p_audit.add_argument("target", type=Path, help="Config file or directory of offline exports.")
    p_audit.add_argument("--actor", default="seralis-cli-local", help="Actor identity.")
    p_audit.add_argument("--policy", default="ROE-OFFLINE-DEFAULT", help="RoE / policy reference.")
    p_audit.add_argument(
        "--pqc-profile",
        choices=("standard", "sensitive"),
        default="standard",
        help="NIST IR 8547 deadline profile.",
    )
    p_audit.add_argument("--auditor-org", default="Seralis Advisory", help="Auditor org name.")
    p_audit.add_argument("--client-org", default="Confidential Client", help="Client org name.")
    p_audit.add_argument("--json-out", type=Path, default=None, help="JSON report output path.")
    p_audit.add_argument("--md-out", type=Path, default=None, help="Markdown report output path.")
    p_audit.add_argument("--cbom-out", type=Path, default=None, help="CycloneDX 1.7 CBOM JSON.")
    p_audit.add_argument("--sarif-out", type=Path, default=None, help="SARIF 2.1.0 JSON path.")
    p_audit.add_argument("--pdf-out", type=Path, default=None, help="Typst PDF output path.")
    p_audit.add_argument("--sign-key", type=Path, default=None, help="PEM private key for PAdES.")
    p_audit.add_argument("--sign-cert", type=Path, default=None, help="PEM X.509 cert for PAdES.")
    p_audit.add_argument("--chain-out", type=Path, default=None, help="SHA-256 audit chain JSON.")
    p_audit.add_argument("--persist", action="store_true", help="Persist results to PostgreSQL.")
    p_audit.add_argument("--db-url", default=None, help=f"DB URL (defaults to ${DB_URL_ENV}).")

    p_anon = sub.add_parser("anonymize", help="Anonymize configs via netconan + anti-leak check.")
    p_anon.add_argument("src", type=Path, help="Source config file or directory.")
    p_anon.add_argument("--out", type=Path, required=True, help="Output file or directory.")
    p_anon.add_argument("--salt", default="seralis-local-anon-v1", help="Deterministic salt.")
    p_anon.add_argument("--sensitive-word", action="append", default=[], help="Word to redact.")
    p_anon.add_argument("--reversible-map", type=Path, default=None, help="Local IP map JSON.")

    p_diff = sub.add_parser("diff", help="Compare Before vs After audit snapshots.")
    p_diff.add_argument("before", type=Path, help="Before config file or directory.")
    p_diff.add_argument("after", type=Path, help="After config file or directory.")
    p_diff.add_argument("--json-out", type=Path, default=None, help="Diff JSON output path.")
    p_diff.add_argument("--md-out", type=Path, default=None, help="Diff Markdown output path.")

    p_pqc = sub.add_parser(
        "pqc-check", help="Instant NIST IR 8547 PQC check on an SSH/IKE snippet."
    )
    p_pqc.add_argument("snippet", help="Raw SSH/TLS/IKE line or path to a text file.")
    p_pqc.add_argument("--pqc-profile", choices=("standard", "sensitive"), default="standard")
    p_pqc.add_argument("--json-out", type=Path, default=None, help="Optional JSON output path.")

    register_verify_subparsers(sub)
    register_ops_subparsers(sub)
    register_extension_subparsers(sub)
    return parser


def _normalize_argv(argv: Sequence[str] | None) -> list[str]:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] not in _SUBCOMMANDS and not args[0].startswith("-"):
        return ["audit", *args]
    return args


def _cmd_audit(args: argparse.Namespace) -> int:
    store: PostgresStore | None = None
    if args.persist:
        try:
            store = PostgresStore(dsn=args.db_url)
        except MissingDatabaseUrlError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    profile: PqcProfile = args.pqc_profile
    report = run_audit_path(
        args.target,
        actor_identity=args.actor,
        policy_ref=args.policy,
        pqc_profile=profile,
    )
    chain = AuditChain()
    for res in report.results:
        for ev in res.ipoe_events:
            chain.append(
                actor_identity=ev.actor_identity,
                policy_ref=ev.policy_ref,
                action_type=ev.action_type,
                target_ref=ev.target_ref,
                outcome=ev.outcome,
                evidence_hash=ev.evidence_hash,
                details=ev.details,
            )

    write_reports(report, json_out=args.json_out, md_out=args.md_out)
    if args.cbom_out is not None:
        write_cyclonedx_cbom(report, args.cbom_out, profile=profile)
    if args.sarif_out is not None:
        write_sarif_report(report, args.sarif_out)

    if args.pdf_out is not None:
        tip = chain.tip_hash or "unsigned-local-run"
        if args.sign_key is not None and args.sign_cert is not None:
            with tempfile.TemporaryDirectory(prefix="seralis_pdf_sign_") as tmp_dir:
                unsigned_pdf = Path(tmp_dir) / "unsigned.pdf"
                _, data_hash = render_pdf_typst(
                    report,
                    unsigned_pdf,
                    auditor_org=args.auditor_org,
                    client_org=args.client_org,
                    chain_tip_hash=tip,
                )
                sig_info = sign_pdf_pades(
                    unsigned_pdf,
                    args.pdf_out,
                    key_pem=args.sign_key,
                    cert_pem=args.sign_cert,
                )
                chain.append(
                    actor_identity=args.actor,
                    policy_ref=args.policy,
                    action_type="pdf_pades_sign",
                    target_ref=args.pdf_out.name,
                    outcome="allowed",
                    evidence_hash=sig_info.pdf_sha256,
                    details={"report_data_sha256": data_hash, "sig_alg": sig_info.sig_alg},
                )
        else:
            render_pdf_typst(
                report,
                args.pdf_out,
                auditor_org=args.auditor_org,
                client_org=args.client_org,
                chain_tip_hash=tip,
            )

    if args.chain_out is not None:
        chain.save(args.chain_out)

    s = report.summary
    unparsed_total = sum(len(r.unparsed_lines) for r in report.results)
    print(format_quantum_table(report), end="\n\n")
    print(
        f"Seralis Audit Complete | files={s.files_scanned} skipped={s.files_skipped} "
        f"assets={s.assets_count} findings={s.audit_findings_count} "
        f"(critical={s.findings_by_severity.get('critical', 0)}, "
        f"high={s.findings_by_severity.get('high', 0)}) "
        f"pqc_score={s.pqc_readiness_score} pqc_vulnerable={s.pqc_vulnerable_count} "
        f"unparsed_lines={unparsed_total}"
    )

    if store is not None:
        db_stats = store.save_results(report.results)
        print(f"PostgreSQL Persistence OK | {db_stats}")
    return 0


def _cmd_anonymize(args: argparse.Namespace) -> int:
    try:
        res = anonymize_path(
            args.src,
            args.out,
            salt=args.salt,
            sensitive_words=args.sensitive_word,
            reversible_map_out=args.reversible_map,
        )
    except GuardViolationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    print(
        f"Seralis Anonymize OK | files={res.files_processed} "
        f"public_ips_remapped={res.public_ips_remapped} "
        f"secrets_scrubbed={res.vendor_secrets_scrubbed} "
        f"words_scrubbed={res.sensitive_words_scrubbed}"
    )
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    before = run_audit_path(args.before)
    after = run_audit_path(args.after)
    diff = compare_reports(before, after)
    write_diff_reports(diff, json_out=args.json_out, md_out=args.md_out)
    print(
        f"Seralis Diff Complete | score={diff.score_before}->{diff.score_after} "
        f"(delta={diff.score_delta}) resolved={len(diff.resolved)} "
        f"persistent={len(diff.persistent)} introduced={len(diff.introduced)}"
    )
    return 0


def _cmd_pqc_check(args: argparse.Namespace) -> int:
    candidate = Path(args.snippet)
    text = candidate.read_text(encoding="utf-8") if candidate.is_file() else str(args.snippet)
    profile: PqcProfile = args.pqc_profile
    findings = quick_check_snippet(text, profile=profile)
    summary = compute_pqc_score(findings, profile=profile)
    payload = {
        "summary": summary.model_dump(mode="json"),
        "findings": [f.model_dump(mode="json") for f in findings],
    }
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis PQC Check | score={summary.score} items={summary.total_items} "
        f"vulnerable={summary.quantum_vulnerable_count} critical={summary.critical_count} "
        f"policy={summary.policy_reference} ({summary.policy_published_date})"
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    if isinstance(sys.stdout, io.TextIOWrapper):
        # Piped output uses the Windows code page: a missing sign must not stop the command.
        sys.stdout.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(_normalize_argv(argv))
    handlers = {
        "audit": _cmd_audit,
        "anonymize": _cmd_anonymize,
        "diff": _cmd_diff,
        "pqc-check": _cmd_pqc_check,
        "verify": cmd_verify,
        "purge": cmd_purge,
        "keygen": cmd_keygen,
        "backup-key": cmd_backup_key,
        "ike-decode": cmd_ike_decode,
        "x509-scan": cmd_x509_scan,
        "collect-script": cmd_collect_script,
        "collect-pack": cmd_collect_pack,
        "collect-unpack": cmd_collect_unpack,
        "pqc-firmware": cmd_pqc_firmware,
        "ai-surface-scan": cmd_ai_surface_scan,
        "vendors": cmd_vendors,
        "netgraph-analyze": cmd_netgraph_analyze,
        **EXTENSION_HANDLERS,
    }
    handler = handlers.get(args.command)
    return handler(args) if handler is not None else 2


if __name__ == "__main__":
    raise SystemExit(main())
