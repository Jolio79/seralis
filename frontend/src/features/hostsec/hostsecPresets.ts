/** Synthetic RFC 5737 Windows 11 / Linux snapshots. */

export type OsFamily = "windows" | "linux";
export type CheckStatus = "PASS" | "FAIL" | "WARN" | "SKIP_NEEDS_ADMIN";

export interface ListeningPort {
  protocol: "tcp" | "udp";
  bind_address: string;
  port: number;
  process_name: string;
  exposure: "loopback" | "network_exposed";
}

export interface HostSnapshot {
  captured_at_utc: string;
  hostname_masked: string;
  os_family: OsFamily;
  os_version: string;
  elevated_privilege: boolean;
  listening_ports: ListeningPort[];
  services: Array<{ name: string; image_path: string; unquoted_with_spaces: boolean }>;
  firewall_profiles: Array<{ name: string; enabled: boolean | null }>;
  crypto_pqc: {
    tls10_enabled?: boolean | null;
    tls11_enabled?: boolean | null;
    tls13_enabled?: boolean | null;
    openssh_pqc_kex_supported?: boolean | null;
    sshd_permit_root_login?: boolean | null;
    sshd_password_auth?: boolean | null;
  };
  defense: {
    defender_realtime_enabled?: boolean | null;
    bitlocker_or_luks_enabled?: boolean | null;
    smbv1_enabled?: boolean | null;
    powershell_execution_policy?: string | null;
  };
  scheduled_tasks: Array<{ name: string; action_path: string; runs_from_temp: boolean }>;
  secrets_hygiene: Array<{ kind: string; path_masked: string; issue: string }>;
}

export const PRESET_WIN11_DEV: HostSnapshot = {
  captured_at_utc: "2026-12-20T12:00:00Z",
  hostname_masked: "host-win11-dev01",
  os_family: "windows",
  os_version: "Windows 11 Pro 24H2 (synthetic, RFC 5737)",
  elevated_privilege: false,
  listening_ports: [
    { protocol: "tcp", bind_address: "127.0.0.1", port: 5173, process_name: "node.exe", exposure: "loopback" },
    { protocol: "tcp", bind_address: "0.0.0.0", port: 3389, process_name: "TermService", exposure: "network_exposed" },
    { protocol: "tcp", bind_address: "0.0.0.0", port: 5432, process_name: "postgres.exe", exposure: "network_exposed" },
  ],
  services: [
    {
      name: "LegacyBackupAgent",
      image_path: "C:\\Program Files\\Legacy Backup\\agent service.exe",
      unquoted_with_spaces: true,
    },
  ],
  firewall_profiles: [
    { name: "Domain", enabled: true },
    { name: "Private", enabled: true },
    { name: "Public", enabled: false },
  ],
  crypto_pqc: {
    tls10_enabled: true,
    tls11_enabled: false,
    tls13_enabled: true,
    openssh_pqc_kex_supported: false,
  },
  defense: {
    defender_realtime_enabled: true,
    bitlocker_or_luks_enabled: null,
    smbv1_enabled: true,
    powershell_execution_policy: "Bypass",
  },
  scheduled_tasks: [
    { name: "TempUpdaterTask", action_path: "C:\\Users\\Demo\\AppData\\Local\\Temp\\updater.exe", runs_from_temp: true },
  ],
  secrets_hygiene: [
    { kind: "exposed_secret_file", path_masked: "~/Downloads/.env", issue: "Sensitive file in Downloads" },
  ],
};

export const PRESET_WIN11_HARDENED: HostSnapshot = {
  captured_at_utc: "2026-12-13T12:00:00Z",
  hostname_masked: "host-win11-hardened",
  os_family: "windows",
  os_version: "Windows 11 Pro 24H2 (baseline durcie)",
  elevated_privilege: false,
  listening_ports: [
    { protocol: "tcp", bind_address: "127.0.0.1", port: 8000, process_name: "python.exe", exposure: "loopback" },
  ],
  services: [],
  firewall_profiles: [
    { name: "Domain", enabled: true },
    { name: "Private", enabled: true },
    { name: "Public", enabled: true },
  ],
  crypto_pqc: {
    tls10_enabled: false,
    tls11_enabled: false,
    tls13_enabled: true,
    openssh_pqc_kex_supported: true,
  },
  defense: {
    defender_realtime_enabled: true,
    bitlocker_or_luks_enabled: null,
    smbv1_enabled: false,
    powershell_execution_policy: "RemoteSigned",
  },
  scheduled_tasks: [],
  secrets_hygiene: [],
};

export const PRESET_LINUX_EDGE: HostSnapshot = {
  captured_at_utc: "2026-12-20T12:00:00Z",
  hostname_masked: "host-linux-edge01",
  os_family: "linux",
  os_version: "Ubuntu 24.04 LTS (synthetic, RFC 5737)",
  elevated_privilege: false,
  listening_ports: [
    { protocol: "tcp", bind_address: "127.0.0.1", port: 6379, process_name: "redis-server", exposure: "loopback" },
    { protocol: "tcp", bind_address: "0.0.0.0", port: 22, process_name: "sshd", exposure: "network_exposed" },
    { protocol: "tcp", bind_address: "0.0.0.0", port: 3306, process_name: "mysqld", exposure: "network_exposed" },
  ],
  services: [],
  firewall_profiles: [{ name: "ufw", enabled: false }],
  crypto_pqc: {
    tls13_enabled: true,
    openssh_pqc_kex_supported: false,
    sshd_permit_root_login: true,
    sshd_password_auth: true,
  },
  defense: { bitlocker_or_luks_enabled: null },
  scheduled_tasks: [],
  secrets_hygiene: [
    { kind: "ssh_key_permissions", path_masked: "~/.ssh/id_ed25519", issue: "Permissions 0o644 (attendu 0o600)" },
  ],
};
