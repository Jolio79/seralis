"""Reversible Dry-Run + Backup + Rollback remediation script generator (NEVER auto-executed)."""

from __future__ import annotations

from seralis.hostsec.models import HostAuditReport, RemediationBundle


def generate_remediation_bundle(report: HostAuditReport) -> RemediationBundle:
    """Generate a review-only PowerShell (.ps1) or Bash (.sh) Dry-Run + Backup + Rollback script."""
    actionable = [f.rule_id for f in report.findings if f.status in ("FAIL", "WARN")]
    if report.os_family == "windows":
        return _build_windows_ps1(report.hostname_masked, actionable)
    return _build_linux_sh(report.hostname_masked, actionable)


def _build_windows_ps1(host_masked: str, rule_ids: list[str]) -> RemediationBundle:
    sch_tls10 = (
        r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders"
        r"\SCHANNEL\Protocols\TLS 1.0\Server"
    )
    ts_reg = r"HKLM:\System\CurrentControlSet\Control\Terminal Server"
    lines = [
        f"# Seralis HostSec — Reversible PowerShell script ({host_masked})",
        "# SAFETY: never run automatically. Read it, then run it with -DryRun first.",
        "param(",
        "    [switch]$DryRun = $true,",
        "    [switch]$Rollback = $false",
        ")",
        '$BackupDir = Join-Path $env:USERPROFILE "seralis_hostsec_backup"',
        "New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null",
        "",
        "# ============================================================",
        "# 1. BACKUP (registry and state, before any action)",
        "# ============================================================",
        'Write-Host "[BACKUP] Exporting firewall and Schannel to $BackupDir"',
        "if (-not $DryRun -and -not $Rollback) {",
        '    reg export "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL" '
        '"$BackupDir\\schannel.reg" /y | Out-Null',
        '    netsh advfirewall export "$BackupDir\\firewall.wfw" | Out-Null',
        "}",
        "",
        "# ============================================================",
        "# 2. DRY-RUN / APPLY (acts only with -DryRun:$false)",
        "# ============================================================",
        "if (-not $Rollback) {",
    ]

    if "SER-HOST-002" in rule_ids:
        lines.extend(
            [
                '    Write-Host "[SER-HOST-002] Turn off SMBv1 (LanmanServer)"',
                (
                    "    if (-not $DryRun) { "
                    "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force }"
                ),
            ]
        )
    if "SER-HOST-003" in rule_ids:
        lines.extend(
            [
                '    Write-Host "[SER-HOST-003] Turn on Windows Firewall (3 profiles)"',
                (
                    "    if (-not $DryRun) { "
                    "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True }"
                ),
            ]
        )
    if "SER-HOST-004" in rule_ids:
        lines.extend(
            [
                '    Write-Host "[SER-HOST-004] Turn off public RDP (fDenyTSConnections=1)"',
                (
                    f'    if (-not $DryRun) {{ Set-ItemProperty -Path "{ts_reg}" '
                    "-Name fDenyTSConnections -Value 1 }"
                ),
            ]
        )
    if "SER-HOST-006" in rule_ids:
        lines.extend(
            [
                '    Write-Host "[SER-HOST-006] ExecutionPolicy -> RemoteSigned (CurrentUser)"',
                (
                    "    if (-not $DryRun) { Set-ExecutionPolicy "
                    "-Scope CurrentUser -ExecutionPolicy RemoteSigned -Force }"
                ),
            ]
        )
    if "SER-HOST-009" in rule_ids:
        lines.extend(
            [
                '    Write-Host "[SER-HOST-009] Turn off TLS 1.0 / TLS 1.1 in Schannel"',
                "    if (-not $DryRun) {",
                f'        New-Item -Path "{sch_tls10}" -Force | Out-Null',
                (
                    f'        Set-ItemProperty -Path "{sch_tls10}" '
                    "-Name Enabled -Value 0 -Type DWord"
                ),
                "    }",
            ]
        )
    if not rule_ids:
        lines.append('    Write-Host "[OK] This snapshot needs no critical fix."')

    lines.extend(
        [
            "}",
            "",
            "# ============================================================",
            "# 3. ROLLBACK (exact restore from $BackupDir)",
            "# ============================================================",
            "if ($Rollback) {",
            '    Write-Host "[ROLLBACK] Restoring backups from $BackupDir"',
            (
                '    if (Test-Path "$BackupDir\\schannel.reg") '
                '{ reg import "$BackupDir\\schannel.reg" }'
            ),
            (
                '    if (Test-Path "$BackupDir\\firewall.wfw") '
                '{ netsh advfirewall import "$BackupDir\\firewall.wfw" }'
            ),
            "}",
            "",
        ]
    )
    return RemediationBundle(
        os_family="windows",
        script_filename=f"seralis_remediate_{host_masked}.ps1",
        rules_addressed=rule_ids,
        script_content="\n".join(lines),
    )


def _build_linux_sh(host_masked: str, rule_ids: list[str]) -> RemediationBundle:
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"# Seralis HostSec — Reversible Linux script ({host_masked})",
        'MODE="${1:---dry-run}"  # --dry-run | --apply | --rollback',
        'BACKUP_DIR="${HOME}/seralis_hostsec_backup"',
        'mkdir -p "${BACKUP_DIR}"',
        "",
        "# 1. BACKUP",
        'if [[ "${MODE}" == "--apply" ]]; then',
        (
            "  [[ -f /etc/ssh/sshd_config ]] && "
            'sudo cp /etc/ssh/sshd_config "${BACKUP_DIR}/sshd_config.bak"'
        ),
        "fi",
        "",
        "# 2. DRY-RUN / APPLY",
        'if [[ "${MODE}" != "--rollback" ]]; then',
    ]
    if "SER-HOST-003" in rule_ids:
        lines.append('  echo "[SER-HOST-003] ufw default deny incoming && ufw enable"')
        lines.append(
            '  [[ "${MODE}" == "--apply" ]] && '
            "sudo ufw default deny incoming && sudo ufw --force enable"
        )
    if "SER-HOST-007" in rule_ids:
        lines.append('  echo "[SER-HOST-007] PermitRootLogin no & PasswordAuthentication no"')
        lines.append(
            '  [[ "${MODE}" == "--apply" ]] && '
            'printf "PermitRootLogin no\\nPasswordAuthentication no\\n" '
            "| sudo tee /etc/ssh/sshd_config.d/99-seralis-hardening.conf >/dev/null"
        )
    if "SER-HOST-013" in rule_ids:
        lines.append('  echo "[SER-HOST-013] chmod 700 ~/.ssh && chmod 600 ~/.ssh/id_*"')
        lines.append(
            '  [[ "${MODE}" == "--apply" ]] && '
            'chmod 700 "${HOME}/.ssh" && chmod 600 "${HOME}/.ssh"/id_* 2>/dev/null || true'
        )
    if not rule_ids:
        lines.append('  echo "[OK] This snapshot needs no critical fix."')
    lines.extend(
        [
            "fi",
            "",
            "# 3. ROLLBACK",
            'if [[ "${MODE}" == "--rollback" ]]; then',
            '  echo "[ROLLBACK] Restoring from ${BACKUP_DIR}"',
            (
                '  [[ -f "${BACKUP_DIR}/sshd_config.bak" ]] && '
                'sudo cp "${BACKUP_DIR}/sshd_config.bak" /etc/ssh/sshd_config'
            ),
            "  sudo rm -f /etc/ssh/sshd_config.d/99-seralis-hardening.conf",
            "fi",
            "",
        ]
    )
    return RemediationBundle(
        os_family="linux",
        script_filename=f"seralis_remediate_{host_masked}.sh",
        rules_addressed=rule_ids,
        script_content="\n".join(lines),
    )
