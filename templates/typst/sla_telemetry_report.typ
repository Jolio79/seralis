#let data = json("sla_report_data.json")

#set document(
  title: "Seralis — SLA evidence and multi-layer telemetry report",
  author: data.auditor_org,
)
#set page(
  paper: "a4",
  margin: (top: 20mm, bottom: 20mm, left: 16mm, right: 16mm),
  header: [
    #set text(size: 8pt, fill: rgb("#64748b"))
    #grid(
      columns: (1fr, 1fr),
      align(left)[*SERALIS* · SLA evidence and telemetry],
      align(right)[Client: #data.client_org · #data.generated_at_utc],
    )
    #line(length: 100%, stroke: 0.5pt + rgb("#cbd5e1"))
  ],
  footer: [
    #line(length: 100%, stroke: 0.5pt + rgb("#cbd5e1"))
    #set text(size: 8pt, fill: rgb("#64748b"))
    #grid(
      columns: (2fr, 1fr),
      align(left)[Seralis telemetry (optical · microwave RFC 8561 · satellite · core)],
      align(right)[Page #context counter(page).display("1 / 1", both: true)],
    )
  ],
)
#set text(size: 9.5pt, fill: rgb("#0f172a"))
#set table.cell(breakable: false)

#let sev_badge(sev) = {
  let color = if sev == "critical" { rgb("#dc2626") } else if sev == "high" { rgb("#ea580c") } else { rgb("#0284c7") }
  box(
    fill: color.lighten(85%),
    stroke: 0.6pt + color,
    radius: 3pt,
    inset: (x: 5pt, y: 2pt),
  )[#text(size: 7.5pt, weight: "bold", fill: color)[#upper(sev)]]
}

// Banner
#rect(
  width: 100%,
  fill: rgb("#0f172a"),
  radius: 6pt,
  inset: 16pt,
)[
  #text(size: 9.5pt, fill: rgb("#38bdf8"), weight: "bold")[SERALIS · SLA AND TELEMETRY AUDIT]
  #v(4pt)
  #text(size: 18pt, fill: white, weight: "bold")[SLA evidence — #data.site_name]
  #v(8pt)
  #set text(size: 9pt, fill: rgb("#cbd5e1"))
  #grid(
    columns: (1fr, 1fr),
    row-gutter: 4pt,
    [*Auditor:* #data.auditor_org],
    [*Client:* #data.client_org],
    [*Observation window:* #data.window_hours hours],
    [*Date (UTC):* #data.generated_at_utc],
  )
]

#v(10pt)

= 1. SLA verdict and overall health

#grid(
  columns: (1fr, 1fr, 1fr, 1fr),
  gutter: 8pt,
  rect(width: 100%, fill: rgb("#f1f5f9"), radius: 4pt, inset: 8pt)[
    #text(size: 7.5pt, fill: rgb("#475569"))[MEASURED AVAILABILITY] \
    #text(size: 14pt, weight: "bold", fill: if data.sla_compliant { rgb("#059669") } else { rgb("#dc2626") })[#data.measured_avail_pct%]
  ],
  rect(width: 100%, fill: rgb("#f1f5f9"), radius: 4pt, inset: 8pt)[
    #text(size: 7.5pt, fill: rgb("#475569"))[CONTRACT SLA] \
    #text(size: 14pt, weight: "bold", fill: rgb("#0f172a"))[#data.contract_sla_pct%]
  ],
  rect(width: 100%, fill: rgb("#f1f5f9"), radius: 4pt, inset: 8pt)[
    #text(size: 7.5pt, fill: rgb("#475569"))[EXCESS DOWNTIME] \
    #text(size: 14pt, weight: "bold", fill: if data.sla_compliant { rgb("#059669") } else { rgb("#ea580c") })[+#data.excess_downtime_min min]
  ],
  rect(width: 100%, fill: rgb("#f1f5f9"), radius: 4pt, inset: 8pt)[
    #text(size: 7.5pt, fill: rgb("#475569"))[PHYSICAL HEALTH] \
    #text(size: 14pt, weight: "bold", fill: rgb("#0369a1"))[#data.health_score / 100]
  ],
)

#v(6pt)
#rect(
  width: 100%,
  fill: if data.sla_compliant { rgb("#ecfdf5") } else { rgb("#fef2f2") },
  stroke: (left: 3pt + if data.sla_compliant { rgb("#059669") } else { rgb("#dc2626") }, rest: 0.5pt + rgb("#e2e8f0")),
  radius: 3pt,
  inset: 8pt,
)[
  #text(size: 8.5pt)[*Conclusion:* #data.sla_summary]
]

= 2. Incidents and their physical root cause

#if data.incidents.len() == 0 [
  No physical incident in this period.
] else [
  #table(
    columns: (0.7fr, 0.8fr, 2.3fr, 2.2fr),
    inset: 4.5pt,
    stroke: 0.4pt + rgb("#cbd5e1"),
    fill: (_, row) => if row == 0 { rgb("#e2e8f0") } else { none },
    table.header([*Severity*], [*Layer*], [*Root cause*], [*Effects & action*]),
    ..data.incidents.map(inc => (
      sev_badge(inc.severity),
      text(size: 8pt, weight: "bold")[#upper(inc.root_layer)],
      text(size: 8pt)[#inc.root_cause],
      text(size: 8pt)[*Effects:* #inc.effects \ *Action:* #inc.action],
    )).flatten()
  )
]

= 3. Silent degradation forecast

#if data.drifts.len() == 0 [
  No significant slow drift in the history.
] else [
  #table(
    columns: (0.7fr, 1.2fr, 0.9fr, 3.2fr),
    inset: 4.5pt,
    stroke: 0.4pt + rgb("#cbd5e1"),
    fill: (_, row) => if row == 0 { rgb("#e2e8f0") } else { none },
    table.header([*Severity*], [*Device / metric*], [*Time left*], [*Forecast*]),
    ..data.drifts.map(dr => (
      sev_badge(dr.severity),
      text(size: 8pt)[*#dr.device_id* \ #raw(dr.metric_name)],
      text(size: 8.5pt, weight: "bold")[#dr.days_left days],
      text(size: 8pt)[#dr.summary],
    )).flatten()
  )
]

= 4. Integrity and PAdES signature (`seralis verify`)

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
      - *Report fingerprint (SHA-256):* #raw(data.report_data_sha256) \
      - *PAdES signature:* ECDSA P-384 / SHA-384 (verifiable offline) \
      - *Command:* `seralis verify sla_evidence.pdf --cert signer.crt.pem`
    ],
    align(center + horizon)[
      #image("qr_integrity.svg", width: 24mm)
    ],
  )
]
