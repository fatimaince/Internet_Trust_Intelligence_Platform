import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import AssessmentWorkspace from "./AssessmentWorkspace";

const assessmentId = "11000000-0000-4000-8000-000000000001";
const timestamp = "2027-01-01T12:00:00Z";
const detail = {
  assessment_id: assessmentId,
  target_type: "domain",
  display_target: "example.com",
  status: "completed",
  started_at: timestamp,
  completed_at: timestamp,
  trust: {
    status: "calculated",
    risk_score: 24,
    trust_score: 76,
    confidence_score: 70,
    score_model_version: "1.0.0",
  },
  modules: ["domain", "infrastructure", "behavior", "reputation"].map((module, index) => ({
    assessment_id: assessmentId,
    module_run_id: `22000000-0000-4000-8000-00000000000${index + 1}`,
    module,
    analysis_id: `33000000-0000-4000-8000-00000000000${index + 1}`,
    collection_ids: [`44000000-0000-4000-8000-00000000000${index + 1}`],
    execution_status: "completed",
    collection_status: "success",
    persistence_status: "saved",
    data_quality: "sufficient",
    risk_score: 20 + index,
    confidence_score: 80,
    score_model_version: "1.0.0",
    finding_ids: [],
    evidence_ids: [],
    error_code: null,
    started_at: timestamp,
    completed_at: timestamp,
  })),
};
const summary = {
  assessment_id: assessmentId, target_type: "domain", display_target: "example.com",
  status: "completed", trust: detail.trust, started_at: timestamp, completed_at: timestamp,
  error_code: null,
};

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Unified assessment workspace", () => {
  it("runs all modules and reads the persisted history through real API contracts", async () => {
    let saved = false;
    const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), "http://localhost");
      const path = url.pathname + url.search;
      if (url.pathname === "/api/assessments" && init?.method === "POST") {
        saved = true;
        return { ok: true, status: 200, json: async () => detail } as Response;
      }
      if (url.pathname === "/api/assessments" && init?.method !== "POST") {
        return { ok: true, status: 200, json: async () => saved ? [summary] : [] } as Response;
      }
      if (path === `/api/assessments/${assessmentId}`) {
        return { ok: true, status: 200, json: async () => detail } as Response;
      }
      throw new Error(`Unexpected request: ${path}`);
    });
    vi.stubGlobal("fetch", fetch);

    render(<AssessmentWorkspace onExit={vi.fn()} />);
    await screen.findByText(content => content.includes("Henüz kaydedilmiş ortak değerlendirme yok."));

    fireEvent.change(screen.getByLabelText("Domain veya HTTP(S) adresi"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Dört modülü çalıştır" }));

    expect(await screen.findByText("76 / 100")).toBeTruthy();
    expect(screen.getByText(content => content.includes("Trust score = 100 − risk score."))).toBeTruthy();
    expect(screen.getAllByText("Tamamlandı").length).toBeGreaterThanOrEqual(4);
    expect(fetch).toHaveBeenCalledWith("/api/assessments", expect.objectContaining({ method: "POST" }));
    const post = fetch.mock.calls.find(([path, init]) => String(path) === "/api/assessments" && init?.method === "POST");
    expect(JSON.parse(String(post?.[1]?.body))).toMatchObject({ target: "example.com", idempotency_key: expect.any(String) });

    await waitFor(() => expect(screen.getByRole("button", { name: /example.com/ })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: /example.com/ }));
    await waitFor(() => expect(fetch).toHaveBeenCalledWith(`/api/assessments/${assessmentId}`, expect.anything()));
    expect(screen.getByText("76 / 100")).toBeTruthy();
  });

  it("rejects invalid/private target input before the API call", async () => {
    const fetch = vi.fn(async () => ({ ok: true, status: 200, json: async () => [] } as Response));
    vi.stubGlobal("fetch", fetch);
    render(<AssessmentWorkspace onExit={vi.fn()} />);
    await screen.findByText(content => content.includes("Henüz kaydedilmiş ortak değerlendirme yok."));
    fireEvent.change(screen.getByLabelText("Domain veya HTTP(S) adresi"), {
      target: { value: "https://example.com/?token=private" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Dört modülü çalıştır" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(fetch).toHaveBeenCalledTimes(1); // Only the initial history request.
  });
});
