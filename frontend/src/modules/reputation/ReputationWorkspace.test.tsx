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

function start(body: unknown, status = 200) {
  const fetch = vi.fn().mockResolvedValue({ ok: status === 200, status, json: async () => body });
  vi.stubGlobal("fetch", fetch);
  render(<ReputationWorkspace initialTarget="https://example.test/Pay?q=AbC#private" />);
  expect(fetch).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: /İtibarı analiz et/ }));
  return fetch;
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Reputation Analysis", () => {
  it("submits only once via the shared client and preserves zero risk", async () => {
    const fetch = start(payload);
    await screen.findByText("Toplama tamamlandı");
    expect(fetch).toHaveBeenCalledTimes(1);
    const [path, options] = fetch.mock.calls[0];
    expect(path).toBe("/api/reputation/analyze");
    expect(options.method).toBe("POST");
    expect(JSON.parse(options.body)).toEqual({ target: "https://example.test/Pay?q=AbC" });
    expect(options.headers).not.toHaveProperty("X-API-Key");
    expect(screen.getByText("0")).toBeTruthy();
    expect(screen.getByText(/bildirilen bulgu yok/)).toBeTruthy();
  });

  it("keeps null risk separate from zero confidence for failed collections", async () => {
    start({ ...payload, collection_status: "failed", module_result: { ...result, risk_score: null, confidence_score: 0 } });
    await screen.findByText("Toplama başarısız");
    expect(screen.getByText("Hesaplanamadı")).toBeTruthy();
    expect(screen.getByText("0")).toBeTruthy();
  });

  it("filters actual evidence, keeps partial results and hides raw data", async () => {
    const findings = ["virustotal", "openphish"].map((source, i) => ({
      code: "REP_EVENT_" + i, title: "Bulgu " + i, severity: "high", rationale: "Neden",
      evidence: [{ source, description: "Kanıt", observed_at: time, raw: { verdict: "malicious", secret: "PRIVATE" } }],
    }));
    start({ ...payload, collection_status: "partial", module_result: { ...result, findings, risk_score: 65 } });
    await screen.findByText("Kısmi toplama");
    fireEvent.change(screen.getByLabelText("Kanıt kaynağı"), { target: { value: "openphish" } });
    expect(screen.queryByText("Bulgu 0")).toBeNull();
    fireEvent.click(screen.getByText("Bulgu 1"));
    expect(screen.getByText(/Kaynak kararı · Zararlı/)).toBeTruthy();
    expect(document.body.textContent).not.toContain("PRIVATE");
    fireEvent.change(screen.getByLabelText("Bulgu önem düzeyi"), { target: { value: "info" } });
    expect(screen.getByText(/filtrelere uyan bulgu yok/)).toBeTruthy();
  });

  it.each([400, 401, 422, 500, 503, 200])("does not expose server error details (%i)", async status => {
    start({ error: { message: "PRIVATE" } }, status);
    await screen.findByRole("alert");
    expect(document.body.textContent).not.toContain("PRIVATE");
    expect(screen.queryByLabelText("İtibar raporu")).toBeNull();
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
