#let data = json("report_data.json")

#set document(
  title: "Seralis — Offline Infrastructure & PQC Audit Report",
  author: data.auditor_org,
)
#set page(
  paper: "a4",
  margin: (top: 20mm, bottom: 20mm, left: 16mm, right: 16mm),
  header: [
    #set text(size: 8pt, fill: rgb("#64748b"))
    #grid(
      columns: (1fr, 1fr),
      align(left)[*SERALIS* · #data.auditor_org],
      align(right)[Client: #data.client_org · #data.generated_at_utc],
    )
    #line(length: 100%, stroke: 0.5pt + rgb("#cbd5e1"))
  ],
  footer: [
    #line(length: 100%, stroke: 0.5pt + rgb("#cbd5e1"))
    #set text(size: 8pt, fill: rgb("#64748b"))
    #grid(
      columns: (2fr, 1fr),
      align(left)[Local technical pre-audit · Policy #data.pqc_policy_reference (#data.pqc_policy_date)],
      align(right)[Page #context counter(page).display("1 / 1", both: true)],
    )
  ],
)
#set text(size: 9.5pt, fill: rgb("#0f172a"))
#set table.cell(breakable: false)

#let sev_color(sev) = {
  if sev == "critical" { rgb("#dc2626") }
  else if sev == "high" { rgb("#ea580c") }
  else if sev == "medium" { rgb("#ca8a04") }
  else if sev == "low" { rgb("#2563eb") }
  else { rgb("#475569") }
}

#let badge(label, color) = box(
  fill: color.lighten(85%),
  stroke: 0.6pt + color,
  radius: 3pt,
  inset: (x: 5pt, y: 2pt),
)[#text(size: 8pt, weight: "bold", fill: color)[#upper(label)]]

// Cover Banner
#rect(
  width: 100%,
  fill: rgb("#0f172a"),
  radius: 6pt,
  inset: 16pt,
)[
  #text(size: 10pt, fill: rgb("#38bdf8"), weight: "bold")[SERALIS · SECURITY AND POST-QUANTUM AUDIT REPORT]
  #v(4pt)
  #text(size: 19pt, fill: white, weight: "bold")[Multi-vendor audit and cryptography inventory (NIST IR 8547)]
  #v(8pt)
  #set text(size: 9.5pt, fill: rgb("#cbd5e1"))
  #grid(
    columns: (1fr, 1fr),
    row-gutter: 4pt,
    [*Auditor:* #data.auditor_org],
    [*Client:* #data.client_org],
    [*Date (UTC):* #data.generated_at_utc],
    [*Policy / rules of engagement:* #data.policy_ref],
    [*Post-quantum policy:* #data.pqc_policy_reference (#data.pqc_policy_date)],
    [*Scope:* #data.target_path],
  )
]

#v(10pt)

// Legal Pre-Audit Notice
#rect(
  width: 100%,
  fill: rgb("#f8fafc"),
  stroke: (left: 3pt + rgb("#0284c7"), rest: 0.5pt + rgb("#e2e8f0")),
  radius: 3pt,
  inset: 8pt,
)[
  #text(size: 8.5pt, fill: rgb("#334155"))[
    *What this report is:* it was produced offline, without sending any data to a cloud service. It is a technical pre-audit of hardening and post-quantum readiness. It does not replace a regulatory audit by an accredited body. Every remediation command is a *DRY-RUN [SG-04]* and must be validated in a maintenance window.
  ]
]

#v(10pt)

// Executive KPIs
= 1. Executive summary

#grid(
  columns: (1fr, 1fr, 1fr, 1fr),
  gutter: 8pt,
  rect(width: 100%, fill: rgb("#f1f5f9"), radius: 4pt, inset: 8pt)[
    #text(size: 8pt, fill: rgb("#475569"))[HYGIENE SCORE] \
    #text(size: 16pt, weight: "bold", fill: rgb("#0f172a"))[#data.hygiene_score / 100]
  ],
  rect(width: 100%, fill: rgb("#f1f5f9"), radius: 4pt, inset: 8pt)[
    #text(size: 8pt, fill: rgb("#475569"))[QUANTUM READINESS] \
    #text(size: 16pt, weight: "bold", fill: rgb("#0369a1"))[#data.pqc_readiness_score / 100]
  ],
  rect(width: 100%, fill: rgb("#fef2f2"), radius: 4pt, inset: 8pt)[
    #text(size: 8pt, fill: rgb("#991b1b"))[CRITICAL / HIGH] \
    #text(size: 16pt, weight: "bold", fill: rgb("#dc2626"))[#data.critical_count / #data.high_count]
  ],
  rect(width: 100%, fill: rgb("#fff7ed"), radius: 4pt, inset: 8pt)[
    #text(size: 8pt, fill: rgb("#9a3412"))[BREAK AGAINST QUANTUM] \
    #text(size: 16pt, weight: "bold", fill: rgb("#ea580c"))[#data.pqc_vulnerable_count (#data.pqc_critical_count crit.)]
  ],
)

#v(8pt)

= 2. Devices audited (#data.assets.len())

#table(
  columns: (auto, auto, auto, auto, auto),
  inset: 5pt,
  stroke: 0.4pt + rgb("#cbd5e1"),
  fill: (_, row) => if row == 0 { rgb("#e2e8f0") } else { none },
  [*ID*], [*Hostname*], [*Vendor*], [*OS*], [*Mgmt IP*],
  ..data.assets.map(a => (
    raw(a.external_id), a.name, a.vendor, a.os_version, raw(a.mgmt_ip)
  )).flatten()
)

= 3. Findings and remediation plan (dry run)

#if data.findings.len() == 0 [
  No configuration weakness found in scope.
] else [
  #table(
    columns: (auto, auto, 1.3fr, 1.7fr, auto),
    inset: 4.5pt,
    stroke: 0.4pt + rgb("#cbd5e1"),
    fill: (_, row) => if row == 0 { rgb("#e2e8f0") } else { none },
    table.header([*Severity*], [*Rule*], [*Device*], [*Finding & fix*], [*Risk*]),
    ..data.findings.map(f => (
      badge(f.severity, sev_color(f.severity)),
      text(size: 8pt)[#raw(f.rule_id)],
      text(size: 7.5pt)[#raw(f.asset_external_id)],
      [*#f.title* \ #text(size: 8pt)[#f.remediation]],
      text(size: 7.5pt)[#raw(f.risk_tag)],
    )).flatten()
  )
]

= 4. Cryptography inventory (CBOM, #data.pqc_policy_reference)

#if data.crypto_findings.len() == 0 [
  No cryptography found.
] else [
  #table(
    columns: (1.25fr, 0.7fr, 1.1fr, 0.6fr, 0.75fr, 2.6fr),
    inset: 4.5pt,
    stroke: 0.4pt + rgb("#cbd5e1"),
    fill: (_, row) => if row == 0 { rgb("#e2e8f0") } else { none },
    table.header(
      [*Device*],
      [*Protocol*],
      [*Algorithm*],
      [*Evidence*],
      [*Disallowed after*],
      [*What to do*],
    ),
    ..data.crypto_findings.map(c => (
      text(size: 7.5pt)[#raw(c.asset_external_id)],
      text(size: 8pt)[#c.protocol],
      text(size: 7.5pt)[#raw(c.algorithm)],
      text(size: 7.5pt)[#raw(c.evidence_level)],
      text(size: 7.5pt)[#raw(c.disallowed_after)],
      text(size: 8pt)[#c.remediation],
    )).flatten()
  )
]

= 5. Integrity, evidence chain and offline verification

#rect(
  width: 100%,
  fill: rgb("#f8fafc"),
  stroke: 0.7pt + rgb("#94a3b8"),
  radius: 4pt,
  inset: 10pt,
)[
  #grid(
    columns: (3fr, 1fr),
    gutter: 10pt,
    [
      *Verifiable integrity (`seralis verify`)* \
      #v(4pt)
      #set text(size: 8.5pt)
      - *Report data fingerprint (SHA-256):* #raw(data.report_data_sha256) \
      - *Audit chain tip (`audit_chain`):* #raw(data.chain_tip_hash) \
      - *Chain algorithm:* `sha256-chain-v1` · *Schema:* `1.0` \
      - *Client command:* `seralis verify report.pdf --chain audit_chain.json`
    ],
    align(center + horizon)[
      #image("qr_integrity.svg", width: 26mm)
    ],
  )
]
