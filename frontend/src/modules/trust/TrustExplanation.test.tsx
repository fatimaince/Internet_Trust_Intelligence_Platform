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

const LOW = { domain: 10, infrastructure: 0, behavior: 20, reputation: 40 };

/** Reputation 80 olduğu için ortalama (32,5) kullanılmaz. */
const floored = (trust: Partial<TrustSummary> = {}) =>
  scored(RISKS, { risk_score: 80, trust_score: 20, score_model_version: "1.2.0", ...trust });

/** `missing` modülünün riski yok; kalan üç modülün ortalaması alınır. */
function provisional(missing: Name) {
  const risk = Math.round(MODULES.filter(name => name !== missing)
    .reduce((sum, name) => sum + RISKS[name] / 3, 0) * 100) / 100;
  return detail(MODULES.map(name => run(name, { risk_score: name === missing ? null : RISKS[name] })), {
    status: "calculated", risk_score: risk, trust_score: Math.round((100 - risk) * 100) / 100,
    score_model_version: "1.1.0-provisional",
  });
}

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

  it.each(["1.1.0", "1.2.0"])("keeps the same shares for version %s", version => {
    const result = explainTrust(scored(version === "1.2.0" ? LOW : RISKS, { score_model_version: version }));
    expect(result.contributions?.map(c => c.points)).toEqual(version === "1.2.0" ? [10, 5, 2.5, 0] : [20, 10, 2.5, 0]);
    expect(result).toMatchObject({ provisional: false, blockers: [], floorAverage: null });
  });

  it("reports the average that a serious reputation risk replaced", () => {
    const result = explainTrust(floored());
    expect(result).toMatchObject({ contributions: null, floorAverage: 32.5, provisional: false });
  });

  it.each([
    ["an older model", { score_model_version: "1.1.0" }],
    ["a total that is neither the average nor the reputation risk", { risk_score: 70, trust_score: 30 }],
  ])("does not claim a floor for %s", (_, trust) => {
    expect(explainTrust(floored(trust))).toMatchObject({ contributions: null, floorAverage: null });
  });

  it("does not claim a floor below the threshold", () => {
    const input = scored({ ...LOW, reputation: 59 }, { score_model_version: "1.2.0", risk_score: 59, trust_score: 41 });
    expect(explainTrust(input).floorAverage).toBeNull();
  });

  it("shares a provisional score among the modules that have a risk", () => {
    const result = explainTrust(provisional("infrastructure"));
    // Kalan üç modül toplam riske üçte bir oranında katkı verir.
    expect(result.contributions?.map(c => [c.module, c.points])).toEqual([
      ["reputation", 26.67], ["behavior", 13.33], ["domain", 3.33],
    ]);
    expect(result.provisional).toBe(true);
    expect(result.blockers.map(b => b.module)).toEqual(["infrastructure"]);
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

  it("explains why a serious reputation risk overrides the average", () => {
    render(<TrustExplanation detail={floored()} />);
    const note = screen.getByText(/Tehdit kaynakları bu adres için ciddi bir kayıt bildirdi/);
    expect(note.textContent).toMatch(/ortalaması 32,5/);
    expect(screen.getByText(/100 − 80 = 20/)).toBeTruthy();
    expect(screen.getAllByRole("listitem")).toHaveLength(4);
    expect(screen.queryByText(/katkı payları gösterilemiyor|En büyük pay/)).toBeNull();
    expect(screen.queryByText(/\+\d/)).toBeNull();
  });

  it("explains the override in a provisional score too", () => {
    const input = floored({ score_model_version: "1.2.0-provisional" });
    input.modules[0] = run("domain", { risk_score: 10, execution_status: "partial", collection_status: "partial", data_quality: "partial" });
    render(<TrustExplanation detail={input} />);
    expect(screen.getByRole("heading", { name: "Geçici skor nasıl oluştu?" })).toBeTruthy();
    expect(screen.getByText(/ciddi bir kayıt bildirdi/)).toBeTruthy();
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

  it("labels a provisional score and names the missing module", () => {
    render(<TrustExplanation detail={provisional("infrastructure")} />);
    expect(screen.getByRole("heading", { name: "Geçici skor nasıl oluştu?" })).toBeTruthy();
    const missing = screen.getByRole("list", { name: "Eksik modüller" });
    expect(missing.textContent).toMatch(/Infrastructure.*yeterli kanıt bulunamadı/);
    expect(missing.textContent).not.toContain("Domain");
    expect(screen.queryByText(/Tehdit kaynaklarından/)).toBeNull();
  });

  it("warns when a provisional score lacks threat sources", () => {
    render(<TrustExplanation detail={provisional("reputation")} />);
    expect(screen.getByText(/Tehdit kaynaklarından yeterli bilgi alınamadı/)).toBeTruthy();
  });

  it("does not call a partial module with a risk missing from the score", () => {
    const input = scored(RISKS, { score_model_version: "1.1.0-provisional" });
    input.modules[0] = run("domain", { risk_score: 10, execution_status: "partial", collection_status: "partial", data_quality: "partial" });
    render(<TrustExplanation detail={input} />);
    expect(screen.getByRole("list", { name: "Eksik modüller" }).textContent).toMatch(/Domain.*bir kısmı toplanamadı/);
    expect(screen.getByText(/En büyük pay Reputation/)).toBeTruthy();
    expect(screen.getByText(/100 − 32,5 = 67,5/)).toBeTruthy();
  });

  it("stays honest when no blocking module can be identified", () => {
    render(<TrustExplanation detail={detail(MODULES.map(name => run(name)), { status: "not_calculated" })} />);
    expect(screen.getByText(/Ortak puan henüz hesaplanmadı/)).toBeTruthy();
    expect(screen.queryByRole("listitem")).toBeNull();
  });
});
