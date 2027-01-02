import { describeConfidence, describeRisk, isFinished } from "./scores.ts";

describe("scores", () => {
  it("shows a calculating state while the analysis is running", () => {
    const r = describeRisk({ score: null, level: null, assessment_status: null }, "running");
    expect(r.label).toBe("Calculating");
    expect(r.percent).toBeNull();
    expect(isFinished("running")).toBeFalsy();
    expect(isFinished("failed")).toBeTruthy();
  });
  it("marks a null risk score as not assessable without implying safety", () => {
    const r = describeRisk({ score: null, level: "not_assessed", assessment_status: "not_assessable" }, "completed");
    expect(r.value).toBe("—");
    expect(r.label).toBe("Not assessable");
    expect(r.detail).toMatch(/does not mean the site is safe/);
    expect(r.percent).toBeNull();
  });
  it("treats zero as a valid risk score, distinct from null", () => {
    const r = describeRisk({ score: 0, level: "low", assessment_status: "assessed" }, "completed");
    expect(r.value).toBe("0/100");
    expect(r.label).toBe("Low risk");
    expect(r.percent).toBe(0);
  });
  it("explains a partial assessment", () => {
    const r = describeRisk({ score: 10, level: "low", assessment_status: "partial" }, "completed");
    expect(r.detail).toMatch(/Partial assessment/);
  });
  it("explains that confidence is independent of risk", () => {
    const c = describeConfidence({ score: 89.5, level: "high" }, "completed");
    expect(c.value).toBe("89.5/100");
    expect(c.label).toBe("High confidence");
    expect(c.tone).toBe("conf-high");
    expect(c.detail).toMatch(/independent of risk/);
  });
  it("keeps scores within the supported range", () => {
    expect(describeRisk({ score: 140, level: "critical", assessment_status: "assessed" }, "completed").percent).toBe(100);
  });
});
