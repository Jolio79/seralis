# Architecture

## Path of an audit

```
exported files
  → parsers        one adapter per vendor, or a YAML description
  → domain         assets, findings, unparsed lines, evidence level
  → rules          CEL expressions from config/rules, run in a sandbox
  → pqc            score against the dated policy in config/policies
  → remediation    dry-run commands with their rollback
  → reporting      JSON, Markdown, Typst PDF
  → exports        CycloneDX CBOM, SARIF
  → security       PAdES signature, SHA-256 chain, encrypted vault, purge
```

`services` joins these steps. `api` and `cli` only call `services`, so both give the same result.

## Layers

| Package | Role |
|---|---|
| `core` | Clock in UTC, identifiers, errors, logging |
| `domain` | Data models and the adapter registry |
| `parsers`, `rules`, `remediation`, `audit_l2l3` | From text to findings |
| `pqc` | Policy, scoring, IKE decoding, vendor firmware readiness |
| `topology` | Graph extraction, articulation points, centrality, what-if |
| `discover` | Map from read-only LLDP, OSPF and BGP outputs, latency and MOS |
| `anonymize`, `collector` | Preparing files before they leave a client site |
| `security` | Signature, audit chain, vault, purge certificate |
| `infrastructure`, `jobs` | Optional PostgreSQL storage and background jobs |
| `core_net` | MPLS and SRv6, PTP timing, mobile core and CGNAT sizing, IPAM, disaster recovery |
| `telemetry`, `agent` | Readings from four network layers, root cause, drift, SLA; read-only SNMP collection |
| `hostsec` | Windows and Linux posture, drift, reversible scripts |
| `link_budget` | One textbook radio calculation |

## Decisions worth explaining

**Rules in CEL, not Python.** A rule file comes from a user. Running it as Python would mean running
code from a file. CEL has no access to the system.

**Unknown lines are results.** A parser that skips what it does not understand gives false comfort.
Each skipped line appears in the report.

**Each finding carries an evidence level.** A key size that is absent from the configuration is shown
as not observed. It is never guessed.

**Fixes are text.** Seralis has no code path that writes to a device. Each fix comes with its
rollback and a lockout warning when it can cut access.

**The collector refuses before it asks.** The SNMP agent checks the mandate, the allowlist and the
command before it opens a socket. The tests run it against a simulator on the loopback address.

**The report proves itself.** The PDF is signed and its audit chain is hashed, so a client can check
both without Seralis servers, because there are none.

**The demo is the product.** The static demo is built from a snapshot that the real pipeline
produces from the synthetic fixtures.
