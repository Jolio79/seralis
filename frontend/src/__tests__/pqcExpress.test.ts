import { describe, expect, it } from "vitest";
import { evaluatePqcSnippetOffline } from "../api/client";

describe("evaluatePqcSnippetOffline (NIST IR 8547)", () => {
  it("classifies asymmetric vulnerable, Grover AES-128, hybrid X25519MLKEM768 & AES-256", () => {
    const res = evaluatePqcSnippetOffline(
      "SSH RSA-3072; IPsec IKEv2 DH-MODP-2048 AES-128; TLS X25519MLKEM768 AES-256",
      "standard",
    );
    expect(res.policy_reference).toBe("NIST IR 8547");
    expect(res.policy_published_date).toBe("2026-10-27");
    expect(res.findings.length).toBe(5);

    const rsa = res.findings.find((f) => f.algorithm === "RSA-3072");
    expect(rsa?.pqc_status).toBe("quantum_vulnerable");
    expect(rsa?.pqc_disallowed_after).toBe("2035-12-31");

    const dh = res.findings.find((f) => f.algorithm === "DH-MODP-2048");
    expect(dh?.remediation).toContain("RFC 8784");
  });

  it("enforces stricter 2030 deadline on sensitive profile", () => {
    const res = evaluatePqcSnippetOffline("SSH RSA-3072", "sensitive");
    expect(res.findings[0]?.pqc_disallowed_after).toBe("2030-12-31");
  });
});
