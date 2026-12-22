"""Deterministic synthetic RFC 5737 Windows 11 & Linux HostSnapshot fixtures (100 % offline)."""

from __future__ import annotations

from seralis.hostsec.models import (
    CryptoPqcOsState,
    DefensePosture,
    FirewallProfile,
    HostService,
    HostSnapshot,
    ListeningPort,
    ScheduledTaskEntry,
    SecretHygieneEntry,
)


def build_synthetic_windows11_snapshot(*, hardened: bool = False) -> HostSnapshot:
    """Deterministic RFC 5737 Windows 11 workstation snapshot for offline testing & demo."""
    if hardened:
        return HostSnapshot(
            captured_at_utc="2026-12-20T12:00:00Z",
            hostname_masked="host-win11-hardened",
            os_family="windows",
            os_version="Windows 11 Pro 24H2 (synthetic)",
            elevated_privilege=False,
            listening_ports=[
                ListeningPort(
                    bind_address="127.0.0.1",
                    port=8000,
                    process_name="python.exe",
                    exposure="loopback",
                ),
            ],
            services=[],
            firewall_profiles=[
                FirewallProfile(name="Domain", enabled=True),
                FirewallProfile(name="Private", enabled=True),
                FirewallProfile(name="Public", enabled=True),
            ],
            crypto_pqc=CryptoPqcOsState(
                tls10_enabled=False,
                tls11_enabled=False,
                tls13_enabled=True,
                openssh_pqc_kex_supported=True,
                openssh_kex_sample=["mlkem768x25519-sha256", "sntrup761x25519-sha512"],
            ),
            defense=DefensePosture(
                defender_realtime_enabled=True,
                bitlocker_or_luks_enabled=None,
                smbv1_enabled=False,
                powershell_execution_policy="RemoteSigned",
            ),
            scheduled_tasks=[],
            secrets_hygiene=[],
        )

    return HostSnapshot(
        captured_at_utc="2026-12-20T12:00:00Z",
        hostname_masked="host-win11-dev01",
        os_family="windows",
        os_version="Windows 11 Pro 24H2 (synthetic)",
        elevated_privilege=False,
        listening_ports=[
            ListeningPort(
                bind_address="127.0.0.1",
                port=5173,
                process_name="node.exe",
                exposure="loopback",
            ),
            ListeningPort(
                bind_address="0.0.0.0",
                port=3389,
                process_name="TermService",
                exposure="network_exposed",
            ),
            ListeningPort(
                bind_address="0.0.0.0",
                port=5432,
                process_name="postgres.exe",
                exposure="network_exposed",
            ),
        ],
        services=[
            HostService(
                name="LegacyBackupAgent",
                state="running",
                image_path=r"C:\Program Files\Legacy Backup\agent service.exe",
                unquoted_with_spaces=True,
            ),
        ],
        firewall_profiles=[
            FirewallProfile(name="Domain", enabled=True),
            FirewallProfile(name="Private", enabled=True),
            FirewallProfile(name="Public", enabled=False),
        ],
        crypto_pqc=CryptoPqcOsState(
            tls10_enabled=True,
            tls11_enabled=False,
            tls13_enabled=True,
            openssh_pqc_kex_supported=False,
            openssh_kex_sample=["curve25519-sha256"],
        ),
        defense=DefensePosture(
            defender_realtime_enabled=True,
            bitlocker_or_luks_enabled=None,
            smbv1_enabled=True,
            powershell_execution_policy="Bypass",
        ),
        scheduled_tasks=[
            ScheduledTaskEntry(
                name="TempUpdaterTask",
                action_path=r"C:\Users\Demo\AppData\Local\Temp\updater.exe",
                runs_from_temp=True,
            ),
        ],
        secrets_hygiene=[
            SecretHygieneEntry(
                kind="exposed_secret_file",
                path_masked="~/Downloads/.env",
                issue="Possible sensitive file in an unprotected folder",
            ),
        ],
    )


def build_synthetic_linux_snapshot() -> HostSnapshot:
    """Deterministic RFC 5737 Linux server snapshot for offline testing & demo."""
    return HostSnapshot(
        captured_at_utc="2026-12-20T12:00:00Z",
        hostname_masked="host-linux-edge01",
        os_family="linux",
        os_version="Ubuntu 24.04 LTS (synthetic)",
        elevated_privilege=False,
        listening_ports=[
            ListeningPort(
                bind_address="127.0.0.1",
                port=6379,
                process_name="redis-server",
                exposure="loopback",
            ),
            ListeningPort(
                bind_address="0.0.0.0",
                port=22,
                process_name="sshd",
                exposure="network_exposed",
            ),
            ListeningPort(
                bind_address="0.0.0.0",
                port=3306,
                process_name="mysqld",
                exposure="network_exposed",
            ),
        ],
        services=[],
        firewall_profiles=[FirewallProfile(name="ufw", enabled=False)],
        crypto_pqc=CryptoPqcOsState(
            tls13_enabled=True,
            openssh_pqc_kex_supported=False,
            openssh_kex_sample=["curve25519-sha256"],
            sshd_permit_root_login=True,
            sshd_password_auth=True,
        ),
        defense=DefensePosture(bitlocker_or_luks_enabled=None),
        scheduled_tasks=[],
        secrets_hygiene=[
            SecretHygieneEntry(
                kind="ssh_key_permissions",
                path_masked="~/.ssh/id_ed25519",
                issue="POSIX permissions too open (0o644, expected 0o600)",
            ),
        ],
    )
