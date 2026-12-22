"""100 % read-only local host snapshot collector (Windows 11 & Linux).

Runs WITHOUT elevated Administrator/root privileges by default: unreadable admin-only
controls return `None` so the auditor reports `SKIP_NEEDS_ADMIN` transparently.
NEVER reads or stores raw secret/key contents (metadata & masked paths only).
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import platform
import re
import stat
import subprocess
import sys
from pathlib import Path

from seralis.core.clock import utc_iso
from seralis.hostsec.models import (
    CryptoPqcOsState,
    DefensePosture,
    FirewallProfile,
    HostService,
    HostSnapshot,
    ListeningPort,
    OsFamily,
    PortExposure,
    SecretHygieneEntry,
)

_LOOPBACK_ADDRS = frozenset({"127.0.0.1", "::1", "[::1]", "localhost"})
_EXPOSED_SECRET_EXTS = frozenset({".pem", ".p12", ".pfx", ".key", ".ppk"})
_EXPOSED_SECRET_NAMES = frozenset({".env", ".env.local", ".env.prod", "credentials", "id_rsa"})


def _classify_exposure(bind_addr: str) -> PortExposure:
    cleaned = bind_addr.strip().lower()
    if cleaned in _LOOPBACK_ADDRS or cleaned.startswith("127."):
        return "loopback"
    return "network_exposed"


def _mask_hostname(raw: str) -> str:
    digest = hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"host-{digest}"


def _is_unquoted_service_path(image_path: str) -> bool:
    """Detect CWE-428 unquoted Windows service executable paths containing spaces."""
    raw = image_path.strip()
    if not raw or raw.startswith('"') or raw.startswith("'"):
        return False
    low = raw.lower()
    if low.startswith(("\\systemroot\\", "system32\\", "c:\\windows\\system32\\")):
        return False
    exe_match = re.match(r"^([^\"']+\.exe)\b", raw, flags=re.IGNORECASE)
    if not exe_match:
        return False
    return " " in exe_match.group(1).strip()


def _run_readonly_cmd(cmd: list[str], *, timeout_s: float = 4.0) -> str:
    """Run a read-only command safely across localized Windows OEM & UTF-8 consoles."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
        raw = proc.stdout or b""
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("cp850", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def _parse_windows_netstat(output: str) -> list[ListeningPort]:
    """Locale-independent Windows `netstat -ano` listener parser (EN/FR/DE/ES)."""
    ports: list[ListeningPort] = []
    seen: set[tuple[str, str, int]] = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].lower()
        if proto != "tcp":
            continue
        local, foreign = parts[1], parts[2]
        state_up = parts[3].upper()
        is_listening = foreign in ("0.0.0.0:0", "[::]:0") or state_up in (
            "LISTENING",
            "ÉCOUTE",
            "ECOUTE",
            "ABHÖREN",
            "ESCUCHANDO",
        )
        if not is_listening or ":" not in local:
            continue
        addr_part, port_str = local.rsplit(":", 1)
        if not port_str.isdigit():
            continue
        port = int(port_str)
        addr_clean = addr_part.strip("[]")
        key = (proto, addr_clean, port)
        if key in seen:
            continue
        seen.add(key)
        ports.append(
            ListeningPort(
                protocol="tcp",
                bind_address=addr_clean,
                port=port,
                process_name=f"pid:{parts[4]}" if len(parts) >= 5 else "unknown",
                exposure=_classify_exposure(addr_clean),
            )
        )
    return ports


def _collect_openssh_kex() -> tuple[bool | None, list[str]]:
    out = _run_readonly_cmd(["ssh", "-Q", "kex"], timeout_s=3.0)
    kex_list = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if not kex_list:
        return None, []
    has_pqc = any("mlkem768" in k.lower() or "sntrup761" in k.lower() for k in kex_list)
    return has_pqc, kex_list[:8]


def _collect_secrets_hygiene(home_dir: Path | None = None) -> list[SecretHygieneEntry]:
    """Inspect metadata of ~/.ssh and Desktop/Downloads without EVER reading file content."""
    base = home_dir or Path.home()
    entries: list[SecretHygieneEntry] = []

    ssh_dir = base / ".ssh"
    if ssh_dir.is_dir():
        try:
            for item in sorted(ssh_dir.iterdir()):
                if not item.is_file() or item.suffix == ".pub":
                    continue
                if item.name in ("known_hosts", "known_hosts.old", "config", "authorized_keys"):
                    continue
                if sys.platform != "win32":
                    mode = stat.S_IMODE(item.stat().st_mode)
                    if mode & 0o077:
                        entries.append(
                            SecretHygieneEntry(
                                kind="ssh_key_permissions",
                                path_masked=f"~/.ssh/{item.name}",
                                issue=f"POSIX permissions too open ({oct(mode)}, expected 0o600)",
                            )
                        )
        except OSError:
            pass

    for folder_name in ("Desktop", "Downloads"):
        folder = base / folder_name
        if not folder.is_dir():
            continue
        try:
            for item in sorted(folder.iterdir()):
                if not item.is_file():
                    continue
                low_name = item.name.lower()
                if low_name in _EXPOSED_SECRET_NAMES or item.suffix.lower() in _EXPOSED_SECRET_EXTS:
                    entries.append(
                        SecretHygieneEntry(
                            kind="exposed_secret_file",
                            path_masked=f"~/{folder_name}/{item.name}",
                            issue="Possible sensitive file in an unprotected folder",
                        )
                    )
        except OSError:
            pass
    return entries[:25]


def _collect_windows_registry_state() -> tuple[
    list[HostService],
    list[FirewallProfile],
    CryptoPqcOsState,
    DefensePosture,
    bool,
]:
    if sys.platform != "win32":
        return [], [], CryptoPqcOsState(), DefensePosture(), False

    import winreg

    def read_dword(root: int, subkey: str, value_name: str) -> int | None:
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
                val, _vtype = winreg.QueryValueEx(k, value_name)
                return int(val)
        except OSError:
            return None

    def read_str(root: int, subkey: str, value_name: str) -> str | None:
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
                val, _vtype = winreg.QueryValueEx(k, value_name)
                return str(val)
        except OSError:
            return None

    elevated = False
    try:
        windll = getattr(ctypes, "windll", None)
        elevated = bool(windll.shell32.IsUserAnAdmin()) if windll is not None else False
    except (AttributeError, OSError):
        elevated = False

    fw_base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    fw_profiles: list[FirewallProfile] = []
    for label, sub in (
        ("Domain", "DomainProfile"),
        ("Private", "StandardProfile"),
        ("Public", "PublicProfile"),
    ):
        val = read_dword(winreg.HKEY_LOCAL_MACHINE, f"{fw_base}\\{sub}", "EnableFirewall")
        fw_profiles.append(
            FirewallProfile(name=label, enabled=(val == 1) if val is not None else None)
        )

    schannel_base = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"

    def proto_enabled(proto: str, *, default_val: bool) -> bool:
        en = read_dword(winreg.HKEY_LOCAL_MACHINE, f"{schannel_base}\\{proto}\\Server", "Enabled")
        dis = read_dword(
            winreg.HKEY_LOCAL_MACHINE, f"{schannel_base}\\{proto}\\Server", "DisabledByDefault"
        )
        if en is not None:
            return en != 0
        if dis is not None:
            return dis == 0
        return default_val

    has_pqc_kex, kex_sample = _collect_openssh_kex()
    crypto_state = CryptoPqcOsState(
        tls10_enabled=proto_enabled("TLS 1.0", default_val=False),
        tls11_enabled=proto_enabled("TLS 1.1", default_val=False),
        tls13_enabled=proto_enabled("TLS 1.3", default_val=True),
        openssh_pqc_kex_supported=has_pqc_kex,
        openssh_kex_sample=kex_sample,
    )

    smb1_val = read_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    )
    def_dis = read_dword(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    )
    ps_pol = read_str(
        winreg.HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
        "ExecutionPolicy",
    ) or read_str(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
        "ExecutionPolicy",
    )
    defense = DefensePosture(
        defender_realtime_enabled=(def_dis == 0) if def_dis is not None else None,
        bitlocker_or_luks_enabled=None,
        smbv1_enabled=(smb1_val == 1) if smb1_val is not None else False,
        powershell_execution_policy=ps_pol or "Restricted",
    )

    services: list[HostService] = []
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", 0, winreg.KEY_READ
        ) as root_svc:
            count, _, _ = winreg.QueryInfoKey(root_svc)
            for idx in range(min(count, 400)):
                svc_name = winreg.EnumKey(root_svc, idx)
                img = read_str(
                    winreg.HKEY_LOCAL_MACHINE,
                    f"SYSTEM\\CurrentControlSet\\Services\\{svc_name}",
                    "ImagePath",
                )
                if img and _is_unquoted_service_path(img):
                    services.append(
                        HostService(
                            name=svc_name,
                            state="configured",
                            image_path=img[:160],
                            unquoted_with_spaces=True,
                        )
                    )
    except OSError:
        pass

    return services, fw_profiles, crypto_state, defense, elevated


def collect_local_snapshot() -> HostSnapshot:
    """Collect a 100 % read-only snapshot of the current Windows 11 or Linux host."""
    os_family: OsFamily = "windows" if sys.platform == "win32" else "linux"
    hostname_masked = _mask_hostname(platform.node() or "local")
    os_version = f"{platform.system()} {platform.release()} ({platform.version()[:48]})"

    if os_family == "windows":
        ports = _parse_windows_netstat(_run_readonly_cmd(["netstat", "-ano"], timeout_s=4.0))
        services, fw_profiles, crypto_state, defense, elevated = _collect_windows_registry_state()
    else:
        elevated = hasattr(os, "geteuid") and os.geteuid() == 0
        ports = []
        services = []
        fw_profiles = [FirewallProfile(name="ufw", enabled=None)]
        has_pqc_kex, kex_sample = _collect_openssh_kex()
        crypto_state = CryptoPqcOsState(
            tls13_enabled=True,
            openssh_pqc_kex_supported=has_pqc_kex,
            openssh_kex_sample=kex_sample,
        )
        defense = DefensePosture()

    return HostSnapshot(
        captured_at_utc=utc_iso(),
        hostname_masked=hostname_masked,
        os_family=os_family,
        os_version=os_version,
        elevated_privilege=elevated,
        listening_ports=ports,
        services=services,
        firewall_profiles=fw_profiles,
        crypto_pqc=crypto_state,
        defense=defense,
        scheduled_tasks=[],
        secrets_hygiene=_collect_secrets_hygiene(),
    )
