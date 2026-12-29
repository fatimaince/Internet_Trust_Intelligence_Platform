import { describe, expect, it } from "vitest";
import type { AnalysisView, FindingView } from "../types/api.ts";
import { explainFinding, getAssessmentSummary } from "./explanations.ts";

function analysis(overrides: Partial<AnalysisView> = {}): AnalysisView {
  return {
    id: "00000000-0000-4000-8000-000000000001",
    domain: "example.com",
    status: "completed",
    risk: { score: 0, level: "low", assessment_status: "assessed" },
    confidence: { score: 85, level: "high" },
    links: {},
    ...overrides,
  };
}

function finding(overrides: Partial<FindingView> = {}): FindingView {
  return {
    id: "finding-1",
    code: "NO_IPV6",
    title: "IPv6 kaydı yok",
    category: "characteristic",
    severity: "info",
    is_anomaly: false,
    rationale: "Yalnızca IPv4 kaydı var.",
    entity: "example.com",
    affected: [],
    basis: [],
    details: {},
    ...overrides,
  };
}

describe("plain-language Infrastructure explanations", () => {
  it("explains an ordinary infrastructure characteristic without calling it a threat", () => {
    const result = explainFinding(finding());
    expect(result.heading).toContain("IPv6");
    expect(result.kind).toBe("neutral");
    expect(result.riskNote).toMatch(/risk puanını artırmaz/i);
    expect(result.nextStep).toMatch(/tek başına işlem gerektirmez/i);
  });

  it("explains a data collection issue as missing information, not as safety or danger", () => {
    const result = explainFinding(finding({
      code: "DNS_NXDOMAIN",
      title: "Alan adı DNS'te bulunamadı",
      category: "data_quality",
    }));
    expect(result.kind).toBe("data");
    expect(result.meaning).toMatch(/değerlendirilemedi/i);
    expect(result.riskNote).toMatch(/risk puanını artırmaz/i);
  });

  it("marks a network inconsistency as something to verify without claiming maliciousness", () => {
    const result = explainFinding(finding({
      code: "NON_GLOBAL_IP_IN_PUBLIC_DNS",
      category: "indicator",
      severity: "low",
    }));
    expect(result.kind).toBe("risk");
    expect(result.nextStep).toMatch(/farklı bir DNS/i);
    expect(result.riskNote).toMatch(/kanıtlamaz/i);
  });

  it("does not describe a zero risk score as proof that a site is safe", () => {
    const result = getAssessmentSummary(analysis(), []);
    expect(result.headline).toMatch(/puanlanan bir risk işareti bulunmadı/i);
    expect(result.message).toMatch(/tamamen güvenli/i);
    expect(result.tone).toBe("positive");
  });

  it("does not invent a score when no infrastructure data was collected", () => {
    const result = getAssessmentSummary(analysis({
      risk: { score: null, level: "not_assessed", assessment_status: "not_assessable" },
      confidence: { score: 20, level: "low" },
    }), []);
    expect(result.headline).toMatch(/yeterli altyapı verisi alınamadı/i);
    expect(result.message).toMatch(/puanı hesaplanmadı/i);
    expect(result.tone).toBe("neutral");
  });

  it("explains partial assessments and keeps missing data separate from risk", () => {
    const result = getAssessmentSummary(analysis({
      risk: { score: 0, level: "low", assessment_status: "partial" },
      confidence: { score: 35, level: "low" },
    }), []);
    expect(result.message).toMatch(/değerlendirme kısmi/i);
    expect(result.message).toMatch(/eksik veri risk puanını artırmaz/i);
    expect(result.confidenceText).toMatch(/veri kapsamı sınırlı/i);
  });
});
