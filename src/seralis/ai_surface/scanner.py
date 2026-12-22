"""Offline AI Surface & Shadow MCP Security Scanner (SER-AI-001..SER-AI-005)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

AiSeverity = Literal["critical", "high", "medium", "low"]


class AiSurfaceFinding(BaseModel):
    """One Shadow AI / exposed LLM / unsafe MCP server security finding."""

    rule_id: str
    source_file: str
    severity: AiSeverity
    service: str
    title: str
    evidence: str
    remediation: str


class AiSurfaceScanReport(BaseModel):
    """Aggregated offline scan report for Shadow AI & MCP configurations."""

    files_scanned: int
    findings_count: int
    critical_count: int
    high_count: int
    findings: list[AiSurfaceFinding] = Field(default_factory=list)


_API_KEY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI / LLM Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("HuggingFace Token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("Google AI Key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
)


def _redact_match(raw: str) -> str:
    return f"{raw[:6]}...REDACTED({len(raw)} chars)"


def scan_ai_surface_text(content: str, *, source_file: str = "inline") -> list[AiSurfaceFinding]:
    """Inspect a config/compose/mcp.json text offline for Shadow AI & MCP exposures."""
    findings: list[AiSurfaceFinding] = []
    lower = content.lower()

    # SER-AI-001: Ollama exposed on 0.0.0.0:11434 or public proxy without auth
    if (
        re.search(
            r"(?:0\.0\.0\.0:11434|ollama_host\s*[=:]\s*[\"']?0\.0\.0\.0|['\"]?11434:11434)", lower
        )
        and "127.0.0.1:11434" not in lower
    ):
        findings.append(
            AiSurfaceFinding(
                rule_id="SER-AI-001",
                source_file=source_file,
                severity="critical",
                service="Ollama",
                title="Ollama LLM daemon exposed on all interfaces (0.0.0.0:11434) without auth",
                evidence="Port 11434 bound beyond localhost (no native authentication in Ollama).",
                remediation=(
                    "Bind Ollama strictly to 127.0.0.1:11434 (OLLAMA_HOST=127.0.0.1) and place "
                    "behind an authenticated mTLS/reverse-proxy if remote access is required."
                ),
            )
        )

    # SER-AI-002: vLLM / LiteLLM / OpenAI-compatible proxy exposed without API key enforcement
    if re.search(r"\b(vllm|litellm|text-generation-inference)\b", lower) and not re.search(
        r"(?:--api-key|master_key|vllm_api_key|authorization)", lower
    ):
        findings.append(
            AiSurfaceFinding(
                rule_id="SER-AI-002",
                source_file=source_file,
                severity="high",
                service="vLLM / LiteLLM",
                title="Self-hosted LLM inference gateway lacks explicit API key / auth enforcement",
                evidence="vLLM/LiteLLM service detected without --api-key or MASTER_KEY guard.",
                remediation="Enforce --api-key / LITELLM_MASTER_KEY and restrict ingress via ACL.",
            )
        )

    # SER-AI-003: n8n / Flowise / Langflow exposed on 0.0.0.0 without basic/OIDC auth
    if re.search(r"(?:\bn8n\b|5678:5678|\bflowise\b|\blangflow\b)", lower) and not re.search(
        r"(?:n8n_basic_auth_active\s*[=:]\s*true|flowise_username|langflow_auto_login\s*[=:]\s*false)",
        lower,
    ):
        findings.append(
            AiSurfaceFinding(
                rule_id="SER-AI-003",
                source_file=source_file,
                severity="high",
                service="AI Orchestrator (n8n/Flowise)",
                title="AI workflow orchestrator exposed without explicit authentication hardening",
                evidence="n8n/Flowise/Langflow definition lacks mandatory auth enforcement.",
                remediation="Enable SSO/OIDC or Basic Auth, bind behind reverse proxy & TLS.",
            )
        )

    # SER-AI-004: Unauthenticated remote MCP server (HTTP/SSE) or shell-exec MCP in mcp.json
    if "mcpservers" in lower or "/sse" in lower or "mcp" in source_file.lower():
        try:
            parsed = json.loads(content)
            servers = parsed.get("mcpServers", {}) if isinstance(parsed, dict) else {}
            if isinstance(servers, dict):
                for srv_name, cfg in servers.items():
                    if not isinstance(cfg, dict):
                        continue
                    url = str(cfg.get("url", ""))
                    headers = cfg.get("headers", {})
                    if (
                        url.startswith("http://")
                        and "127.0.0.1" not in url
                        and "localhost" not in url
                    ):
                        findings.append(
                            AiSurfaceFinding(
                                rule_id="SER-AI-004",
                                source_file=source_file,
                                severity="critical",
                                service=f"MCP ({srv_name})",
                                title="Remote MCP server over plaintext HTTP (no TLS)",
                                evidence=f"mcpServers.{srv_name}.url={url}",
                                remediation=(
                                    "Enforce HTTPS + Bearer/mTLS headers on remote MCP servers."
                                ),
                            )
                        )
                    elif url.startswith("https://") and not headers:
                        findings.append(
                            AiSurfaceFinding(
                                rule_id="SER-AI-004",
                                source_file=source_file,
                                severity="high",
                                service=f"MCP ({srv_name})",
                                title="Remote MCP server has no authentication headers configured",
                                evidence=f"mcpServers.{srv_name}.url={url} (empty headers)",
                                remediation=(
                                    "Add scoped Authorization/mTLS credentials via secret store."
                                ),
                            )
                        )
                    cmd = str(cfg.get("command", "")).lower()
                    if cmd in {"sh", "bash", "cmd", "powershell", "pwsh"}:
                        findings.append(
                            AiSurfaceFinding(
                                rule_id="SER-AI-004",
                                source_file=source_file,
                                severity="medium",
                                service=f"MCP ({srv_name})",
                                title="MCP server invokes raw OS shell directly",
                                evidence=f"mcpServers.{srv_name}.command={cmd}",
                                remediation=(
                                    "Replace raw shell MCP wrappers with least-privilege binaries."
                                ),
                            )
                        )
        except json.JSONDecodeError:
            pass

    # SER-AI-005: Hardcoded plaintext LLM API keys in config/compose/env files
    for label, pattern in _API_KEY_PATTERNS:
        for m in pattern.finditer(content):
            findings.append(
                AiSurfaceFinding(
                    rule_id="SER-AI-005",
                    source_file=source_file,
                    severity="critical",
                    service=label,
                    title=f"Hardcoded plaintext {label} exposed in configuration file",
                    evidence=_redact_match(m.group(0)),
                    remediation="Revoke key immediately and inject secrets via OS keyring / Vault.",
                )
            )

    return findings


def scan_ai_surface_path(target: Path) -> AiSurfaceScanReport:
    """Scan a file or directory offline for Shadow AI & MCP security exposures."""
    files = (
        [target]
        if target.is_file()
        else sorted(
            p
            for p in target.rglob("*")
            if p.is_file()
            and p.suffix.lower() in {".yml", ".yaml", ".json", ".conf", ".env", ".txt"}
        )
    )
    all_findings: list[AiSurfaceFinding] = []
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(scan_ai_surface_text(text, source_file=f.name))

    return AiSurfaceScanReport(
        files_scanned=len(files),
        findings_count=len(all_findings),
        critical_count=sum(1 for x in all_findings if x.severity == "critical"),
        high_count=sum(1 for x in all_findings if x.severity == "high"),
        findings=all_findings,
    )
