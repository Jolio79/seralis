import createClient from "openapi-fetch";
import type { paths } from "./schema";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type RemediationRisk = "SAFE_LIVE" | "MAINTENANCE_WINDOW" | "LOCKOUT_RISK";
export type PqcProfile = "standard" | "sensitive";

export interface RemediationPlan {
  vendor: string;
  risk: RemediationRisk;
  commands: string[];
  rollback: string[];
  dry_run_warning: string;
}

export interface AuditFinding {
  rule_id: string;
  asset_external_id: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  evidence_level: "observed" | "inferred" | "unknown";
  remediation_plan?: RemediationPlan | null;
}

export interface CryptoFinding {
  asset_external_id: string;
  protocol: string;
  algorithm: string;
  key_size_bits: number | null;
  pqc_status: "quantum_vulnerable" | "hybrid_transition" | "pqc_ready" | "unknown";
  severity: Severity;
  remediation: string;
  evidence_level: "observed" | "inferred" | "unknown";
  pqc_deprecated_after: string | null;
  pqc_disallowed_after: string | null;
  pqc_reference: string | null;
}

export interface AssetRecord {
  external_id: string;
  name: string;
  asset_type: string;
  vendor: string | null;
  model: string | null;
  os_version: string | null;
  mgmt_ip: string | null;
}

export interface AdapterResult {
  adapter_name: string;
  adapter_version: string;
  assets: AssetRecord[];
  crypto_findings: CryptoFinding[];
  audit_findings: AuditFinding[];
  unparsed_lines: Array<{ line_number: number; content: string; reason: string }>;
}

export interface AuditSummary {
  files_scanned: number;
  files_skipped: number;
  assets_count: number;
  audit_findings_count: number;
  crypto_findings_count: number;
  pqc_vulnerable_count: number;
  pqc_readiness_score: string;
  pqc_critical_count: number;
  pqc_policy_reference: string;
  pqc_policy_published_date: string;
  crypto_not_observed_count: number;
  findings_by_severity: Record<string, number>;
}

export interface AuditRunReport {
  generated_at: string;
  actor_identity: string;
  policy_ref: string;
  target_path: string;
  summary: AuditSummary;
  results: AdapterResult[];
}

export interface AuditDiffReport {
  score_before: string;
  score_after: string;
  score_delta: string;
  pqc_vulnerable_before: number;
  pqc_vulnerable_after: number;
  pqc_delta: number;
  resolved: Array<{ rule_id: string; asset_external_id: string; severity: Severity; title: string }>;
  introduced: Array<{ rule_id: string; asset_external_id: string; severity: Severity; title: string }>;
  persistent: Array<{ rule_id: string; asset_external_id: string; severity: Severity; title: string }>;
}

export interface TopologyNode {
  id: string;
  label: string;
  vendor: string;
  os_version: string;
  mgmt_ip: string | null;
  risk_level: Severity;
  findings_count: number;
  critical_findings: number;
  pqc_vulnerable_count: number;
  exposed_services: string[];
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  link_kind: string;
  quantum_vulnerable: boolean;
}

export interface TopologyGraph {
  disclaimer: string;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
}

export interface DemoSnapshot {
  before: AuditRunReport;
  after: AuditRunReport;
  diff: AuditDiffReport;
  cbom: Record<string, unknown>;
  sarif: Record<string, unknown>;
  topology?: TopologyGraph;
  before_configs: Record<string, string>;
  after_configs: Record<string, string>;
}

export interface PqcExpressResult {
  score: string;
  profile: PqcProfile;
  policy_reference: string;
  policy_published_date: string;
  findings: CryptoFinding[];
}

const API_BASE = (import.meta.env.VITE_API_URL as string | undefined) ?? "";

export const apiClient = createClient<paths>({
  baseUrl: API_BASE,
  credentials: "include",
});

export async function loadStaticDemoSnapshot(): Promise<DemoSnapshot> {
  const res = await fetch(`${import.meta.env.BASE_URL}demo/rfc5737_demo.json`);
  if (!res.ok) {
    throw new Error(`Could not load the sample audit (${res.status})`);
  }
  return (await res.json()) as DemoSnapshot;
}

const PQC_PATTERNS: Array<{
  regex: RegExp;
  protocol: string;
  status: CryptoFinding["pqc_status"];
  severity: Severity;
  remediation: string;
}> = [
  {
    regex: /\b(X25519MLKEM768|SNTRUP761X25519)\b/gi,
    protocol: "SSH/TLS",
    status: "hybrid_transition",
    severity: "info",
    remediation: "Hybrid post-quantum exchange active (meets the NIST IR 8547 transition).",
  },
  {
    regex: /\b(ML-?KEM-(?:512|768|1024)|ML-?DSA-(?:44|65|87)|SLH-?DSA)\b/gi,
    protocol: "PQC",
    status: "pqc_ready",
    severity: "info",
    remediation: "Standard post-quantum algorithm active (NIST FIPS 203/204/205).",
  },
  {
    regex: /\b(RSA[-_ ]?(?:1024|2048|3072|4096)|ECDSA[-_ ]?P-?(?:256|384|521)|ED25519)\b/gi,
    protocol: "SSH/TLS",
    status: "quantum_vulnerable",
    severity: "high",
    remediation: "Breaks against a quantum computer at any key size (NIST IR 8547). Plan ML-KEM and ML-DSA.",
  },
  {
    regex: /\b(DH-?MODP-?(?:1024|2048|3072|4096)|ECDH-?P(?:256|384|521))\b/gi,
    protocol: "IPsec IKEv2",
    status: "quantum_vulnerable",
    severity: "high",
    remediation: "Breaks against a quantum computer. Enable IPsec PPK (RFC 8784) now, then move to RFC 9370 with ML-KEM.",
  },
  {
    regex: /\b(3DES|DES|RC4|MD5|SHA-?1)\b/gi,
    protocol: "Symmetric/Hash",
    status: "quantum_vulnerable",
    severity: "critical",
    remediation: "Already broken without a quantum computer. Replace now with AES-256-GCM and SHA-384 or stronger.",
  },
  {
    regex: /\b(AES-?128)\b/gi,
    protocol: "Symmetric",
    status: "hybrid_transition",
    severity: "low",
    remediation: "NIST still accepts AES-128. Stricter policies such as CNSA 2.0 require AES-256, so prefer it for new links.",
  },
  {
    regex: /\b(AES-?256|CHACHA20-POLY1305|MACSEC-?256|SHA-?384|SHA-?512)\b/gi,
    protocol: "Symmetric/Hash",
    status: "pqc_ready",
    severity: "info",
    remediation: "Holds against a quantum computer.",
  },
];

/** Pure client-side NIST IR 8547 evaluator for static demo mode (zero backend required). */
export function evaluatePqcSnippetOffline(
  snippet: string,
  profile: PqcProfile = "standard",
): PqcExpressResult {
  const disallowedKey = profile === "sensitive" ? "2030-12-31" : "2035-12-31";
  const seen = new Set<string>();
  const findings: CryptoFinding[] = [];

  for (const spec of PQC_PATTERNS) {
    const matches = snippet.match(spec.regex) ?? [];
    for (const raw of matches) {
      const algo = raw.toUpperCase().replace(/\s+/g, "-");
      const key = `${spec.protocol}:${algo}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const isWeakClassical = /1024/.test(algo) || spec.severity === "critical";
      const severity: Severity = isWeakClassical ? "critical" : spec.severity;
      findings.push({
        asset_external_id: "EXPRESS-CHECK",
        protocol: spec.protocol,
        algorithm: algo,
        key_size_bits: null,
        pqc_status: spec.status,
        severity,
        remediation: spec.remediation,
        evidence_level: "observed",
        pqc_deprecated_after: spec.status === "quantum_vulnerable" ? "2030-12-31" : null,
        pqc_disallowed_after: spec.status === "quantum_vulnerable" ? disallowedKey : null,
        pqc_reference: "NIST IR 8547",
      });
    }
  }

  let totalWeight = 0;
  for (const item of findings) {
    if (item.pqc_status === "pqc_ready") totalWeight += 100;
    else if (item.pqc_status === "hybrid_transition") totalWeight += item.severity === "medium" ? 70 : 85;
    else if (item.severity === "critical") totalWeight += 0;
    else totalWeight += 25;
  }
  const score = findings.length === 0 ? "100.00" : (totalWeight / findings.length).toFixed(2);

  return {
    score,
    profile,
    policy_reference: "NIST IR 8547",
    policy_published_date: "2026-10-27",
    findings,
  };
}
