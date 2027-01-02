import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import ReputationWorkspace from "./ReputationWorkspace";
import { prepareTarget } from "./services/api";

const time = "2027-01-01T10:00:00Z";
const result = {
  module: "reputation", entity: "example.test", analyzed_at: time,
  risk_score: 0, confidence_score: 85, findings: [],
};
const payload = {
  analysis_id: "33000000-0000-4000-8000-000000000003",
  assessment_id: "11000000-0000-4000-8000-000000000001",
  collection_id: "22000000-0000-4000-8000-000000000002",
  collection_status: "success", collected_at: time, rules_version: "1.0.0",
  score_model_version: "1.0.0", sources: ["openphish"],
  persistence_status: "saved", error_code: null, module_result: result,
};

function start(body: unknown, status = 200, history: unknown[] = []) {
  const fetch = vi.fn().mockImplementation((input: RequestInfo | URL) => {
    if (String(input).startsWith("/api/reputation/history?")) {
      return Promise.resolve({ ok: true, status: 200, json: async () => history });
    }
    return Promise.resolve({ ok: status === 200, status, json: async () => body });
  });
  vi.stubGlobal("fetch", fetch);
  render(<ReputationWorkspace initialTarget="https://example.test/Pay?q=AbC#private" />);
  expect(fetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /Analyze reputation/ }));
  return fetch;
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Reputation Analysis", () => {
  it("submits only once via the shared client and preserves zero risk", async () => {
    const fetch = start(payload);
    await screen.findByText("Collection completed");
    await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
    const [path, options] = fetch.mock.calls[0];
    expect(path).toBe("/api/reputation/analyze");
    expect(options.method).toBe("POST");
    expect(JSON.parse(options.body)).toEqual({ target: "https://example.test/Pay?q=AbC" });
    expect(options.headers).not.toHaveProperty("X-API-Key");
    expect(screen.getByText("0")).toBeTruthy();
    expect(screen.getByText(/No findings were reported/)).toBeTruthy();
  });


  it("shows a risk delta only when the API confirms a comparable historical baseline", async () => {
    const comparison = {
      status: "comparable",
      previous_analysis_id: "55000000-0000-4000-8000-000000000005",
      previous_analyzed_at: "2026-12-31T10:00:00Z",
      previous_risk_score: 30,
      risk_score_delta: 12.5,
      previous_confidence_score: 70,
      confidence_score_delta: 11,
    };
    start(payload, 200, [{
      analysis_id: payload.analysis_id,
      assessment_id: payload.assessment_id,
      collection_id: payload.collection_id,
      target_type: "url",
      display_target: "example.test",
      collection_status: "success",
      rules_version: "1.0.0",
      score_model_version: "1.0.0",
      risk_score: 42.5,
      confidence_score: 81,
      collected_at: time,
      analyzed_at: time,
      baseline_comparison: comparison,
    }]);

    expect(await screen.findByText("Risk increased")).toBeTruthy();
    expect(screen.getByText("+12.5 points")).toBeTruthy();
    expect(screen.getByText("30 / 100")).toBeTruthy();
  });

  it("keeps null risk separate from zero confidence for failed collections", async () => {
    start({ ...payload, collection_status: "failed", module_result: { ...result, risk_score: null, confidence_score: 0 } });
    await screen.findByText("Collection failed");
    expect(screen.getByText("Not calculated")).toBeTruthy();
    expect(screen.getByText("0")).toBeTruthy();
  });

  it("filters actual evidence, keeps partial results and hides raw data", async () => {
    const findings = ["virustotal", "openphish"].map((source, i) => ({
      code: "REP_EVENT_" + i, title: "Finding " + i, severity: "high", rationale: "Reason",
      evidence: [{ source, description: "Evidence", observed_at: time, raw: { verdict: "malicious", secret: "PRIVATE" } }],
    }));
    start({ ...payload, collection_status: "partial", module_result: { ...result, findings, risk_score: 65 } });
    await screen.findByText("Partial collection");
    fireEvent.change(screen.getByLabelText("Evidence source"), { target: { value: "openphish" } });
    expect(screen.queryByText("Finding 0")).toBeNull();
    fireEvent.click(screen.getByText("Finding 1"));
    expect(screen.getByText(/Source verdict · Malicious/)).toBeTruthy();
    expect(document.body.textContent).not.toContain("PRIVATE");
    fireEvent.change(screen.getByLabelText("Finding severity"), { target: { value: "info" } });
    expect(screen.getByText(/no findings match these filters/i)).toBeTruthy();
  });

  it.each([400, 401, 422, 500, 503, 200])("does not expose server error details (%i)", async status => {
    start({ error: { message: "PRIVATE" } }, status);
    await screen.findByRole("alert");
    expect(document.body.textContent).not.toContain("PRIVATE");
    expect(screen.queryByLabelText("Reputation report")).toBeNull();
  });

  it.each(["https://user:pass@example.test", "https://example.test/?%74oken=private",
    "ftp://example.test", "https://example.test/?api%255Fkey=private"])("rejects private or unsupported input %s", target => {
    expect(prepareTarget(target)).toBeNull();
  });

  it.each(["example.test", "8.8.8.8", "2606:4700:4700::1111", "https://[2606:4700:4700::1111]/Pay"])("keeps %s", target => {
    expect(prepareTarget(target)).toBe(target);
  });

  it("cancels a pending request on exit", async () => {
    const fetch = vi.fn().mockReturnValue(new Promise(() => {}));
    vi.stubGlobal("fetch", fetch);
    const view = render(<ReputationWorkspace initialTarget="example.test" />);
    const button = screen.getByRole("button");
    fireEvent.click(button);
    fireEvent.click(button);
    await waitFor(() => expect(fetch).toHaveBeenCalledTimes(1));
    expect(button.hasAttribute("disabled")).toBe(true);
    view.unmount();
    expect(fetch.mock.calls[0][1].signal.aborted).toBe(true);
  });
});
