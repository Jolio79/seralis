# Seralis

**Find the cryptography in your routers that a quantum computer will break, and the date NIST wants it gone.**

[![Live demo](https://img.shields.io/badge/Live%20demo-in%20your%20browser-f5a623.svg)](https://jolio79.github.io/seralis/)
[![CI](https://github.com/Jolio79/seralis/actions/workflows/ci.yml/badge.svg)](https://github.com/Jolio79/seralis/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Seralis reads the configuration files you already export from Cisco, Huawei, Juniper, MikroTik, ZTE,
Arista, Fortinet and Nokia devices. It lists the RSA, Diffie-Hellman and other algorithms they use,
scores them against NIST IR 8547, and writes a CycloneDX CBOM. It also finds ordinary weaknesses,
such as Telnet left open, with the fix and its rollback.

It runs on your computer. It sends nothing to a cloud service and never writes to a device.

![Seralis demo](docs/demo.gif)

## Try it in one command

With [uv](https://docs.astral.sh/uv/getting-started/installation/) installed, on Windows, macOS or Linux:

```sh
uvx --python 3.14 --from git+https://github.com/Jolio79/seralis seralis demo
```

```text
DEVICE                       PROTOCOL     ALGORITHM                         VS QUANTUM      NIST CUT-OFF
CISCO-CORE-DC-ALPHA-RTRA     SSH          RSA-1024                          TOO WEAK TODAY  now
CISCO-CORE-DC-ALPHA-RTRA     IPsec IKEv2  DH (group not set in the export)  BREAKS          2035-12-31
HUAWEI-AGG-POP-BETA-NE40E    SSH/STelnet  RSA-2048                          BREAKS          2035-12-31
HUAWEI-AGG-POP-BETA-NE40E    NETCONF/SSH  SSH host key (not in export)      unknown         -
JUNIPER-PE-EPSILON-MX204     SSH          RSA                               BREAKS          2035-12-31
JUNIPER-PE-EPSILON-MX204     IPsec IKEv2  DH-MODP-2048                      BREAKS          2035-12-31
MIKROTIK-EDGE-POP-GAMMA-CCR  SSH          RSA                               BREAKS          2035-12-31
ZTE-CORE-PE-DELTA-ZTE        SSH          RSA-1024                          TOO WEAK TODAY  now

5 routers, 7 algorithms a quantum computer breaks, readiness 20.62/100.
43 configuration findings, 9 critical.

Now try your own exports:  seralis audit ./configs --cbom-out cbom.json
```

Then point it at a folder of your own exports:

```sh
uvx --python 3.14 --from git+https://github.com/Jolio79/seralis seralis audit ./configs --cbom-out cbom.json
```

No terminal at hand? The [live demo](https://jolio79.github.io/seralis/) shows the same sample audit
in the browser.

## Check every pull request

If you keep network configurations in Git, this workflow puts the findings in the Security tab:

```yaml
permissions:
  contents: read
  security-events: write

jobs:
  seralis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Jolio79/seralis@main
        with:
          target: configs/
```

## What it does

| Step | What you get |
|---|---|
| Import | Cisco IOS, Huawei VRP, Juniper Junos, MikroTik RouterOS, ZTE ZXROS, plus Arista, Fortinet and Nokia described in YAML. Lines the parser does not understand are listed, never dropped. |
| Audit | Sandboxed CEL rules, severity, evidence level, and a dry-run fix with its rollback. |
| Compare | Before and after, side by side, with what was resolved and what was introduced. |
| Map | Logical topology, single points of failure (Tarjan), centrality (Brandes), and the effect of losing one node. |
| Post-quantum | Scoring against NIST IR 8547, CycloneDX 1.7 CBOM and SARIF 2.1.0 exports. |
| Report | Typst PDF signed with PAdES (ECDSA P-384), a SHA-256 audit chain, and an attested purge. |

### Telecom engineering

| Topic | What you get |
|---|---|
| Case study | One synthetic 18 km link at 15 GHz under three climates, and why the same radio meets a 99.99% commitment in one and misses it in another. |
| Operator core | MPLS and SRv6 checks (route-target leaks, MTU, label depth), PTP time error against the ±1.5 µs limit for 5G TDD, CGNAT sizing (RFC 7422), IPAM overlaps, disaster recovery against RTO and RPO. |
| Monitoring and SLA | Optical, microwave, satellite and core readings joined to one root cause, drift forecast, OpenMetrics export, signed proof of availability. |
| Link budget | Free-space loss, received level, margin and first Fresnel zone. |

### Host hardening and authorised testing

| Topic | What you get |
|---|---|
| Host audit | Windows 11 and Linux posture against CIS-style checks and post-quantum settings, drift between two dates, reversible script that starts in dry-run. |
| Read-only collector | An SNMP collector that needs a written mandate and an explicit allowlist, and refuses any write command. |
| Method | How the private edition frames bug bounty work: scope first, minimum traffic, evidence, human review. |

| Case study: rain decides | Operator core |
| :---: | :---: |
| ![Case study](docs/screenshots/case-study.png) | ![Operator core](docs/screenshots/core-network.png) |

| Network graph | Post-quantum inventory |
| :---: | :---: |
| ![Topology](docs/screenshots/topology.png) | ![PQC and CBOM](docs/screenshots/pqc.png) |

## Work on the code

Requires [uv](https://docs.astral.sh/uv/) and Node.js 22. This signs a report and verifies it:

```powershell
uv sync --python 3.14
uv run seralis keygen --out-dir reports_out/pki
uv run seralis audit tests/fixtures/rfc5737 `
  --cbom-out reports_out/cbom.json `
  --sarif-out reports_out/results.sarif `
  --chain-out reports_out/audit_chain.json `
  --pdf-out reports_out/report_signed.pdf `
  --sign-key reports_out/pki/seralis_signer.key.pem `
  --sign-cert reports_out/pki/seralis_signer.cert.pem
uv run seralis verify reports_out/report_signed.pdf --cert reports_out/pki/seralis_signer.cert.pem
```

Web interface, demo build:

```powershell
Set-Location frontend
npm ci
npm run build:demo
npx vite preview --outDir dist-demo
```

## How it is built

Python 3.14, FastAPI, Pydantic v2 and SQLAlchemy on one side; React 19, TypeScript, Vite and
Tailwind 4 on the other. The command line and the API call the same functions.
[Architecture](docs/ARCHITECTURE.md) explains the layers and the main decisions.

Rules the test suite and the CI enforce:

| ID | Rule | Proof |
|---|---|---|
| SG-01 | No dynamic code execution; rules run in a CEL sandbox | `tests/rules` |
| SG-02 | Only documentation or private IPv4 addresses in the repository | `tests/security/test_no_real_data_leak.py` |
| SG-03 | No configuration line is silently ignored | `tests/parsers` |
| SG-04 | Read-only: fixes are proposed, never applied | `tests/remediation` |
| SG-05 | Post-quantum scores cite a dated policy file | `tests/pqc` |
| SG-06 | The command line and the API give the same result | `tests/api/test_cli_api_parity.py` |
| SG-07 | The audit chain and the PDF signature verify offline | `tests/security/test_audit_chain_and_pades.py` |
| SG-08 | No GPL, AGPL, SSPL or BUSL runtime dependency | CI license gate |

## Scope of this repository

This is the public part of Seralis. A private edition holds the detailed radio, satellite and fibre
engineering models, project files and the tools used for authorised security testing. This repository
shows their results and their method, not their code.

## Contributing

The most useful contribution is a vendor. Each one is a YAML file in [config/vendors](config/vendors),
so you can add yours without writing Python. [CONTRIBUTING.md](CONTRIBUTING.md) shows how. A
[new vendor request](https://github.com/Jolio79/seralis/issues/new?template=new_vendor.yml) with an
anonymised sample helps too.

If Seralis is useful to you, a star helps other network engineers find it.

## Limits

- An audit reads exported files. It does not see what a device does at run time.
- The post-quantum score follows the published timeline of NIST IR 8547; it does not predict when a
  quantum computer will exist.
- The figures of the case study are rounded results from the private edition. This repository cannot
  recompute them.
- The link budget ignores rain, gases, terrain and multipath. Do not size a real link with it.

## License

[Apache-2.0](LICENSE).
