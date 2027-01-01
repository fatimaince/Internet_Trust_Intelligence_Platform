import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import type { AssessmentDetail, AssessmentModuleRun, TrustSummary } from "../../types/integration";
import TrustExplanation, { explainTrust } from "./index";

const MODULES = ["domain", "infrastructure", "behavior", "reputation"] as const;
type Name = (typeof MODULES)[number];

function run(module: Name, changes: Partial<AssessmentModuleRun> = {}): AssessmentModuleRun {
  return {
    assessment_id: "a-1", module_run_id: "run-" + module, module, analysis_id: null,
    collection_ids: [], execution_status: "completed", collection_status: "success",
    persistence_status: "saved", data_quality: "sufficient", risk_score: 0, confidence_score: 90,
    score_model_version: "1.0", finding_ids: [], evidence_ids: [], error_code: null,
    started_at: null, completed_at: null, ...changes,
  };
}

function detail(modules: AssessmentModuleRun[], trust: Partial<TrustSummary> = {}): AssessmentDetail {
  return {
    assessment_id: "a-1", target_type: "domain", display_target: "example.test",
    status: "completed", started_at: null, completed_at: null, error_code: null, modules,
    trust: {
      status: "not_assessable", risk_score: null, trust_score: null,
      confidence_score: null, score_model_version: null, ...trust,
    },
  };
}

function scored(risks: Record<Name, number>, trust: Partial<TrustSummary> = {}) {
  const risk = MODULES.reduce((sum, name) => sum + risks[name] * 0.25, 0);
  return detail(MODULES.map(name => run(name, { risk_score: risks[name] })), {
    status: "calculated", risk_score: risk, trust_score: 100 - risk, score_model_version: "1.0.0", ...trust,
  });
}

const RISKS = { domain: 10, infrastructure: 0, behavior: 40, reputation: 80 };

describe("explainTrust", () => {
  it("shows how much each module adds, largest first", () => {
    const result = explainTrust(scored(RISKS));
    expect(result.contributions?.map(c => [c.module, c.risk, c.points])).toEqual([
      ["reputation", 80, 20], ["behavior", 40, 10], ["domain", 10, 2.5], ["infrastructure", 0, 0],
    ]);
    expect(result.blockers).toEqual([]);
  });

  it.each([
    ["an unknown model version", { score_model_version: "2.0.0" }],
    ["a total that does not match the modules", { risk_score: 50, trust_score: 50 }],
  ])("does not guess contributions for %s", (_, trust) => {
    expect(explainTrust(scored(RISKS, trust)).contributions).toBeNull();
  });

  it.each<[string, Partial<AssessmentModuleRun>, RegExp]>([
    ["partial collection", { execution_status: "partial", collection_status: "partial", data_quality: "partial", error_code: "collection_partial" }, /bir kısmı toplanamadı/],
    ["failed collection", { execution_status: "failed", collection_status: "failed", data_quality: "insufficient", risk_score: null, error_code: "collection_failed" }, /veri toplanamadı/i],
    ["timeout", { execution_status: "timed_out", collection_status: null, data_quality: "insufficient", risk_score: null, error_code: "timeout" }, /zamanında tamamlanmadı/],
    ["unavailable service", { execution_status: "skipped", collection_status: null, data_quality: "insufficient", risk_score: null, error_code: "unavailable" }, /çalıştırılamadı/],
    ["running module", { execution_status: "running", collection_status: null, data_quality: "unknown", risk_score: null }, /henüz tamamlanmadı/],
    ["successful run without a score", { risk_score: null }, /yeterli kanıt bulunamadı/],
  ])("names the module that blocks the score: %s", (_, changes, reason) => {
    const modules = MODULES.map(name => run(name, name === "behavior" ? changes : {}));
    const result = explainTrust(detail(modules));
    expect(result.contributions).toBeNull();
    expect(result.blockers.map(b => b.module)).toEqual(["behavior"]);
    expect(result.blockers[0].reason).toMatch(reason);
  });

  it("reports a module that is missing from the assessment", () => {
    const modules = MODULES.filter(name => name !== "domain").map(name => run(name));
    expect(explainTrust(detail(modules)).blockers).toEqual([
      { module: "domain", reason: expect.stringMatching(/sonucu yok/) },
    ]);
  });

  it("does not change its input", () => {
    const input = scored(RISKS);
    const before = structuredClone(input);
    explainTrust(input);
    expect(input).toEqual(before);
  });
});

describe("TrustExplanation", () => {
  it("explains a calculated score in plain Turkish", () => {
    render(<TrustExplanation detail={scored(RISKS)} />);
    expect(screen.getByRole("heading", { name: "Bu puan nasıl oluştu?" })).toBeTruthy();
    expect(screen.getByText(/En büyük pay Reputation modülünden geldi/)).toBeTruthy();
    const items = screen.getAllByRole("listitem");
    expect(items).toHaveLength(4);
    expect(within(items[0]).getByText("Reputation")).toBeTruthy();
    expect(items[0].textContent).toContain("+20 puan");
    expect(items[2].textContent).toContain("+2,5 puan");
    expect(screen.getByText(/100 − 32,5 = 67,5/)).toBeTruthy();
    expect(screen.getByText(/güvenlik garantisi değildir/)).toBeTruthy();
  });

  it("does not name a largest contributor when every risk is zero", () => {
    render(<TrustExplanation detail={scored({ domain: 0, infrastructure: 0, behavior: 0, reputation: 0 })} />);
    expect(screen.getByText(/Hiçbir modül risk puanı eklemedi/)).toBeTruthy();
    expect(screen.queryByText(/En büyük pay/)).toBeNull();
  });

  it("still shows module risks when contributions cannot be verified", () => {
    render(<TrustExplanation detail={scored(RISKS, { score_model_version: "2.0.0" })} />);
    expect(screen.getByText(/katkı payları gösterilemiyor/)).toBeTruthy();
    expect(screen.getByText(/80 \/ 100/)).toBeTruthy();
    expect(screen.queryByText(/\+\d/)).toBeNull();
  });

  it("explains a missing score without presenting it as safe", () => {
    const modules = MODULES.map(name => run(name, name === "reputation" ? { risk_score: null } : {}));
    render(<TrustExplanation detail={detail(modules)} />);
    expect(screen.getByRole("heading", { name: "Puan neden hesaplanamadı?" })).toBeTruthy();
    expect(screen.getAllByRole("listitem")).toHaveLength(1);
    expect(screen.getByRole("listitem").textContent).toMatch(/Reputation.*yeterli kanıt bulunamadı/);
    expect(screen.getByText(/güvenli olduğu anlamına gelmez/)).toBeTruthy();
    expect(screen.queryByText(/\/ 100/)).toBeNull();
  });

  it("stays honest when no blocking module can be identified", () => {
    render(<TrustExplanation detail={detail(MODULES.map(name => run(name)), { status: "not_calculated" })} />);
    expect(screen.getByText(/Ortak puan henüz hesaplanmadı/)).toBeTruthy();
    expect(screen.queryByRole("listitem")).toBeNull();
  });
});
