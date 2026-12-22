/** Client-side Seralis HostSec engine (100 % offline parity for static demo & local UI). */

import type { CheckStatus, HostSnapshot, OsFamily } from "./hostsecPresets";

export {
  PRESET_LINUX_EDGE,
  PRESET_WIN11_DEV,
  PRESET_WIN11_HARDENED,
  type CheckStatus,
  type HostSnapshot,
  type ListeningPort,
  type OsFamily,
} from "./hostsecPresets";

export interface HostFinding {
  rule_id: string;
  pillar: string;
  cis_ref: string;
  status: CheckStatus;
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  evidence_masked: string;
  remediation: string;
}

export interface HostAuditResult {
  hostname_masked: string;
  os_family: OsFamily;
  os_version: string;
  hardening_index: number;
  exposed_ports: number;
  loopback_ports: number;
  failed_count: number;
  warn_count: number;
  skipped_admin_count: number;
  pillar_scores: Array<{ id: string; label: string; score: number }>;
  findings: HostFinding[];
}

export interface HostDriftSummary {
  severity: "NONE" | "LOW" | "HIGH" | "CRITICAL";
  score_delta: number;
  new_exposed_ports: string[];
  new_services: string[];
  new_failed_rules: string[];
}

const RISKY_PORTS = new Set([23, 445, 1433, 2375, 3306, 5432, 5900, 6379, 9200, 27017]);

export function auditHostSnapshotClient(snap: HostSnapshot): HostAuditResult {
  const findings: HostFinding[] = [];
  const pillars: Record<string, { label: string; pen: number }> = {
    network_ports: { label: "Network & ports", pen: 0 },
    services_privileges: { label: "Services & privileges", pen: 0 },
    crypto_pqc_os: { label: "Cryptography & post-quantum", pen: 0 },
    defense_encryption: { label: "Defence & encryption", pen: 0 },
    secrets_hygiene: { label: "Secrets", pen: 0 },
  };
  let totalPen = 0;

  const add = (
    rule_id: string,
    pillar: string,
    cis_ref: string,
    severity: HostFinding["severity"],
    penalty: number,
    status: CheckStatus,
    title: string,
    evidence_masked: string,
    remediation: string,
  ) => {
    findings.push({ rule_id, pillar, cis_ref, status, severity, title, evidence_masked, remediation });
    if (status === "FAIL") {
      totalPen += penalty;
      pillars[pillar].pen += penalty * 2;
    } else if (status === "WARN") {
      totalPen += Math.max(3, Math.floor(penalty / 2));
      pillars[pillar].pen += penalty;
    }
  };

  const risky = snap.listening_ports.filter(
    (p) => p.exposure === "network_exposed" && RISKY_PORTS.has(p.port),
  );
  add(
    "SER-HOST-001",
    "network_ports",
    "CIS 9.1 / Network exposure",
    "critical",
    18,
    risky.length > 0 ? "FAIL" : "PASS",
    "Critical port exposed on 0.0.0.0 / ::",
    risky.length > 0 ? risky.map((p) => `${p.protocol}/${p.port} (${p.process_name})`).join(", ") : "No critical port exposed",
    "Listen on 127.0.0.1 only, or filter with the firewall.",
  );

  if (snap.os_family === "windows") {
    add(
      "SER-HOST-002",
      "network_ports",
      "CIS Win11 18.4.x",
      "critical",
      15,
      snap.defense.smbv1_enabled == null ? "SKIP_NEEDS_ADMIN" : snap.defense.smbv1_enabled ? "FAIL" : "PASS",
      "Obsolete SMBv1 protocol enabled",
      snap.defense.smbv1_enabled ? "LanmanServer\\SMB1=1 active" : "SMBv1 disabled",
      "Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false).",
    );
  }

  const disabledFw = snap.firewall_profiles.filter((f) => f.enabled === false).map((f) => f.name);
  const allUnknownFw = snap.firewall_profiles.length === 0 || snap.firewall_profiles.every((f) => f.enabled == null);
  add(
    "SER-HOST-003",
    "network_ports",
    "CIS 9.1–9.3 / UFW",
    "high",
    14,
    allUnknownFw ? "SKIP_NEEDS_ADMIN" : disabledFw.length > 0 ? "FAIL" : "PASS",
    "Host firewall off on a profile",
    disabledFw.length > 0 ? `Off: ${disabledFw.join(", ")}` : "Firewall profiles active",
    "Turn the firewall on for every network profile.",
  );

  if (snap.os_family === "windows") {
    const rdp = snap.listening_ports.some((p) => p.exposure === "network_exposed" && p.port === 3389);
    add(
      "SER-HOST-004",
      "network_ports",
      "CIS Win11 18.10.57",
      "high",
      10,
      rdp ? "FAIL" : "PASS",
      "Remote Desktop (3389) exposed to the network",
      rdp ? "TCP/3389 listens on 0.0.0.0" : "RDP not exposed",
      "Turn RDP off, or require a VPN and NLA.",
    );

    const unq = snap.services.filter((s) => s.unquoted_with_spaces).map((s) => s.name);
    add(
      "SER-HOST-005",
      "services_privileges",
      "CWE-428 / Services",
      "high",
      12,
      unq.length > 0 ? "FAIL" : "PASS",
      "Unquoted Windows service path",
      unq.length > 0 ? `Services: ${unq.join(", ")}` : "No unquoted path",
      "Put ImagePath in double quotes.",
    );

    const pol = (snap.defense.powershell_execution_policy ?? "").toLowerCase();
    add(
      "SER-HOST-006",
      "services_privileges",
      "CIS Win11 18.10.88",
      "medium",
      7,
      !pol ? "SKIP_NEEDS_ADMIN" : pol === "bypass" || pol === "unrestricted" ? "WARN" : "PASS",
      "PowerShell policy too permissive",
      `ExecutionPolicy=${snap.defense.powershell_execution_policy ?? "inconnue"}`,
      "Set ExecutionPolicy to RemoteSigned.",
    );

    const oldTls = Boolean(snap.crypto_pqc.tls10_enabled || snap.crypto_pqc.tls11_enabled);
    add(
      "SER-HOST-009",
      "crypto_pqc_os",
      "NIST SP 800-52r2",
      "high",
      10,
      oldTls ? "FAIL" : "PASS",
      "TLS 1.0 / 1.1 enabled in Schannel",
      oldTls ? "TLS 1.0 or 1.1 active in Schannel" : "TLS 1.0/1.1 disabled",
      "Turn off TLS 1.0 and TLS 1.1 in Schannel.",
    );
  } else {
    const badSsh = Boolean(snap.crypto_pqc.sshd_permit_root_login || snap.crypto_pqc.sshd_password_auth);
    add(
      "SER-HOST-007",
      "services_privileges",
      "CIS Linux 5.2.x",
      "critical",
      16,
      badSsh ? "FAIL" : "PASS",
      "SSH root login or password sign-in enabled",
      badSsh ? "PermitRootLogin/PasswordAuthentication=yes" : "sshd_config durci",
      "Configurer PermitRootLogin no & PasswordAuthentication no.",
    );
  }

  add(
    "SER-HOST-010",
    "crypto_pqc_os",
    "NIST IR 8547 / OpenSSH",
    "medium",
    6,
    snap.crypto_pqc.openssh_pqc_kex_supported == null
      ? "SKIP_NEEDS_ADMIN"
      : snap.crypto_pqc.openssh_pqc_kex_supported
        ? "PASS"
        : "WARN",
    "OpenSSH post-quantum key exchange (mlkem768 / sntrup761)",
    snap.crypto_pqc.openssh_pqc_kex_supported ? "Hybrid post-quantum exchange available" : "Classical key exchange only",
    "Update to OpenSSH 9.9 or later (mlkem768x25519-sha256).",
  );

  add(
    "SER-HOST-012",
    "defense_encryption",
    "CIS BitLocker / LUKS",
    "high",
    10,
    snap.defense.bitlocker_or_luks_enabled == null
      ? "SKIP_NEEDS_ADMIN"
      : snap.defense.bitlocker_or_luks_enabled
        ? "PASS"
        : "FAIL",
    "System disk encryption (BitLocker / LUKS)",
    snap.defense.bitlocker_or_luks_enabled == null ? "Needs admin rights (read-only kept)" : "Checked",
    "Turn on BitLocker (TPM) or LUKS2.",
  );

  const exposedSec = snap.secrets_hygiene.map((e) => e.path_masked);
  add(
    "SER-HOST-014",
    "secrets_hygiene",
    "CIS secrets",
    "high",
    10,
    exposedSec.length > 0 ? "WARN" : "PASS",
    "SSH keys and sensitive files (.env / .pem)",
    exposedSec.length > 0 ? `Found (content never read): ${exposedSec.join(", ")}` : "No local leak found",
    "Use Windows DPAPI or Keyring, and chmod 600 on ~/.ssh.",
  );

  const hardening_index = Math.max(5, Math.min(100, 100 - totalPen));
  return {
    hostname_masked: snap.hostname_masked,
    os_family: snap.os_family,
    os_version: snap.os_version,
    hardening_index,
    exposed_ports: snap.listening_ports.filter((p) => p.exposure === "network_exposed").length,
    loopback_ports: snap.listening_ports.filter((p) => p.exposure === "loopback").length,
    failed_count: findings.filter((f) => f.status === "FAIL").length,
    warn_count: findings.filter((f) => f.status === "WARN").length,
    skipped_admin_count: findings.filter((f) => f.status === "SKIP_NEEDS_ADMIN").length,
    pillar_scores: Object.entries(pillars).map(([id, v]) => ({
      id,
      label: v.label,
      score: Math.max(10, Math.min(100, 100 - v.pen)),
    })),
    findings,
  };
}

export function diffSnapshotsClient(baseline: HostSnapshot, current: HostSnapshot): HostDriftSummary {
  const repB = auditHostSnapshotClient(baseline);
  const repC = auditHostSnapshotClient(current);
  const bPorts = new Set(baseline.listening_ports.filter((p) => p.exposure === "network_exposed").map((p) => `${p.protocol}/${p.port}`));
  const newPorts = current.listening_ports
    .filter((p) => p.exposure === "network_exposed" && !bPorts.has(`${p.protocol}/${p.port}`))
    .map((p) => `${p.protocol}/${p.port} (${p.process_name})`);
  const bSvcs = new Set(baseline.services.map((s) => s.name));
  const newSvcs = current.services.filter((s) => !bSvcs.has(s.name)).map((s) => s.name);
  const bFails = new Set(repB.findings.filter((f) => f.status === "FAIL").map((f) => f.rule_id));
  const newFails = repC.findings.filter((f) => f.status === "FAIL" && !bFails.has(f.rule_id)).map((f) => f.rule_id);
  const delta = repC.hardening_index - repB.hardening_index;
  const severity = newFails.length > 0 ? "CRITICAL" : newPorts.length > 0 ? "HIGH" : delta < 0 ? "LOW" : "NONE";
  return { severity, score_delta: delta, new_exposed_ports: newPorts, new_services: newSvcs, new_failed_rules: newFails };
}

export function generateRemediationPreview(report: HostAuditResult): string {
  const ext = report.os_family === "windows" ? "PowerShell (.ps1)" : "Bash (.sh)";
  const rules = report.findings.filter((f) => f.status === "FAIL" || f.status === "WARN").map((f) => f.rule_id);
  if (report.os_family === "windows") {
    return [
      `# Seralis HostSec — Reversible ${ext} script (${report.hostname_masked})`,
      `# Rules covered: ${rules.join(", ") || "none"}`,
      "param([switch]$DryRun = $true, [switch]$Rollback = $false)",
      "# 1. BACKUP -> reg export SCHANNEL + netsh advfirewall export",
      "# 2. DRY-RUN -> preview, no change while -DryRun:$true",
      "# 3. ROLLBACK -> reg import + netsh advfirewall import",
    ].join("\n");
  }
  return [
    "#!/usr/bin/env bash",
    `# Seralis HostSec — Reversible ${ext} script (${report.hostname_masked})`,
    `# Rules covered: ${rules.join(", ") || "none"}`,
    'MODE="${1:---dry-run}"  # --dry-run | --apply | --rollback',
    "# 1. BACKUP -> copy /etc/ssh/sshd_config",
    "# 2. DRY-RUN -> preview, no change by default",
    "# 3. ROLLBACK -> restauration exacte",
  ].join("\n");
}
