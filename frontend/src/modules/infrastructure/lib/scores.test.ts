import { describeConfidence, describeRisk, isFinished } from "./scores.ts";

describe("scores", () => {
  it("hazır değilken hesaplanıyor gösterir", () => {
    const r = describeRisk({ score: null, level: null, assessment_status: null }, "running");
    expect(r.label).toBe("Hesaplanıyor");
    expect(r.percent).toBeNull();
    expect(isFinished("running")).toBeFalsy();
    expect(isFinished("failed")).toBeTruthy();
  });
  it("null risk skoru 'değerlendirilemedi'dir ve güvenli anlamına gelmediğini söyler", () => {
    const r = describeRisk({ score: null, level: "not_assessed", assessment_status: "not_assessable" }, "completed");
    expect(r.value).toBe("—");
    expect(r.label).toBe("Değerlendirilemedi");
    expect(r.detail).toMatch(/güvenli/);
    expect(r.percent).toBeNull();
  });
  it("0 puan geçerli bir risk skorudur (null ile karıştırılmaz)", () => {
    const r = describeRisk({ score: 0, level: "low", assessment_status: "assessed" }, "completed");
    expect(r.value).toBe("0/100");
    expect(r.label).toBe("Düşük risk");
    expect(r.percent).toBe(0);
  });
  it("kısmi değerlendirme açıklaması", () => {
    const r = describeRisk({ score: 10, level: "low", assessment_status: "partial" }, "completed");
    expect(r.detail).toMatch(/Kısmi değerlendirme/);
  });
  it("güven skoru riskten bağımsız olduğunu belirtir", () => {
    const c = describeConfidence({ score: 89.5, level: "high" }, "completed");
    expect(c.value).toBe("89,5/100");
    expect(c.label).toBe("Yüksek güven");
    expect(c.tone).toBe("conf-high");
    expect(c.detail).toMatch(/Riskten bağımsız/);
  });
  it("skor aralık dışına taşmaz", () => {
    expect(describeRisk({ score: 140, level: "critical", assessment_status: "assessed" }, "completed").percent).toBe(100);
  });
});
