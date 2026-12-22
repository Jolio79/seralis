# Security Policy — Seralis

## Reporting a Vulnerability

Please report security vulnerabilities responsibly by opening a private security advisory on GitHub (or contacting the maintainer directly). Do **not** include real client configurations, credentials, or non-RFC 5737 IP addresses in public issues.

## Core Security Invariants (v1)

- **Zero dynamic code execution (`SG-01`)**: declarative rules use `cel-python` only (`eval`/`exec`/`pickle` are blocked in CI).
- **Zero real data in public repository (`SG-02`)**: all public fixtures and demos strictly use RFC 5737 / RFC 1918 addresses and synthetic hostnames.
- **Local-First (`SG-10`)**: Seralis v1 never sends client configurations or audit results to external cloud services.
- **Tamper-evident audit trail (`SG-07`)**: every audit run records an append-only SHA-256 chain.
