import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { DemoSnapshot } from "../api/client";
import { SeralisShell } from "../App";

const MOCK_DEMO: DemoSnapshot = {
  before: {
    generated_at: "2026-12-19T00:00:00Z",
    actor_identity: "demo-rfc5737",
    policy_ref: "DEMO-RFC5737",
    target_path: "demo/rfc5737",
    summary: {
      files_scanned: 4,
      files_skipped: 0,
      assets_count: 4,
      audit_findings_count: 1,
      crypto_findings_count: 1,
      pqc_vulnerable_count: 1,
      pqc_readiness_score: "25.00",
      pqc_critical_count: 0,
      pqc_policy_reference: "NIST IR 8547",
      pqc_policy_published_date: "2026-10-27",
      crypto_not_observed_count: 0,
      findings_by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
    },
    results: [
      {
        adapter_name: "cisco-ios",
        adapter_version: "0.2.0",
        assets: [
          {
            external_id: "CISCO-CORE-RTR",
            name: "Core-DC-Alpha-RtrA",
            asset_type: "router",
            vendor: "Cisco",
            model: "IOS-XE",
            os_version: "17.12",
            mgmt_ip: "10.20.0.10",
          },
        ],
        audit_findings: [
          {
            rule_id: "SER-NET-001",
            asset_external_id: "CISCO-CORE-RTR",
            category: "cleartext_management",
            severity: "critical",
            title: "Cleartext Telnet management enabled",
            description: "Telnet exposes credentials.",
            remediation: "Enforce SSH-only transport.",
            evidence_level: "observed",
            remediation_plan: {
              vendor: "Cisco",
              risk: "LOCKOUT_RISK",
              commands: ["line vty 0 15", " transport input ssh"],
              rollback: ["line vty 0 15", " transport input telnet ssh"],
              dry_run_warning: "DRY-RUN ONLY [SG-04]",
            },
          },
        ],
        crypto_findings: [
          {
            asset_external_id: "CISCO-CORE-RTR",
            protocol: "SSH",
            algorithm: "RSA-2048",
            key_size_bits: 2048,
            pqc_status: "quantum_vulnerable",
            severity: "high",
            remediation: "Migrate to ML-KEM / ML-DSA.",
            evidence_level: "observed",
            pqc_deprecated_after: "2030-12-31",
            pqc_disallowed_after: "2035-12-31",
            pqc_reference: "NIST IR 8547",
          },
        ],
        unparsed_lines: [],
      },
    ],
  },
  after: {
    generated_at: "2026-12-19T00:00:00Z",
    actor_identity: "demo-rfc5737",
    policy_ref: "DEMO-RFC5737",
    target_path: "demo/rfc5737_hardened",
    summary: {
      files_scanned: 4,
      files_skipped: 0,
      assets_count: 4,
      audit_findings_count: 0,
      crypto_findings_count: 1,
      pqc_vulnerable_count: 1,
      pqc_readiness_score: "25.00",
      pqc_critical_count: 0,
      pqc_policy_reference: "NIST IR 8547",
      pqc_policy_published_date: "2026-10-27",
      crypto_not_observed_count: 0,
      findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    },
    results: [],
  },
  diff: {
    score_before: "29.75",
    score_after: "100.00",
    score_delta: "70.25",
    pqc_vulnerable_before: 1,
    pqc_vulnerable_after: 1,
    pqc_delta: 0,
    resolved: [
      {
        rule_id: "SER-NET-001",
        asset_external_id: "CISCO-CORE-RTR",
        severity: "critical",
        title: "Cleartext Telnet management enabled",
      },
    ],
    introduced: [],
    persistent: [],
  },
  cbom: { bomFormat: "CycloneDX", specVersion: "1.7" },
  sarif: { version: "2.1.0", runs: [] },
  before_configs: { "cisco_core_rtr.cfg": "transport input telnet ssh\n" },
  after_configs: { "cisco_core_rtr.cfg": "transport input ssh\n" },
};

describe("SeralisShell 4-screen UX", () => {
  it("navigates across all 4 screens, opens CodeMirror diff, PQC Express & Purge guard", async () => {
    render(<SeralisShell initialDemoSnapshot={MOCK_DEMO} />);

    // Screen 2 (Dashboard) opens with finding & remediation Dry-Run drawer
    expect(await screen.findByText("SER-NET-001")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Cleartext Telnet management enabled"));
    expect(screen.getByText(/DRY-RUN ONLY \[SG-04\]/)).toBeInTheDocument();

    // Open CodeMirror 6 visual diff (lazy chunk)
    fireEvent.click(screen.getByRole("tab", { name: /Before \/ after/i }));
    expect(await screen.findByTestId("codemirror-diff-container", {}, { timeout: 5000 })).toBeInTheDocument();

    // Screen 3 (PQC & CBOM + Express Tester — lazy chunk)
    fireEvent.click(screen.getByRole("button", { name: "Post-quantum" }));
    expect(await screen.findByText(/Check one line of configuration/i, {}, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export CycloneDX 1.7/i })).toBeInTheDocument();

    // Screen 4 (Reports & Purge guard)
    fireEvent.click(screen.getByRole("button", { name: "Report & purge" }));
    expect(await screen.findByText(/seralis verify signed_report.pdf/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Run the attested purge/i })).toBeDisabled();

    // Screen 1 (Import & 1-Click Demo)
    fireEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByRole("button", { name: /Open the sample audit/i })).toBeInTheDocument();
  }, 20000);
});
