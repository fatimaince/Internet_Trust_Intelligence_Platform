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
    await screen.findByText(content => content.includes("No unified assessments have been saved yet."));

    fireEvent.change(screen.getByLabelText("Domain or HTTP(S) URL"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Run all four modules" }));

    expect(await screen.findByText("76 / 100")).toBeTruthy();
    expect(screen.getByText(content => content.includes("Trust score = 100 − total risk:"))).toBeTruthy();
    expect(screen.getAllByText("Completed").length).toBeGreaterThanOrEqual(4);
    expect(fetch).toHaveBeenCalledWith("/api/assessments", expect.objectContaining({ method: "POST" }));
    const post = fetch.mock.calls.find(([path, init]) => String(path) === "/api/assessments" && init?.method === "POST");
    expect(JSON.parse(String(post?.[1]?.body))).toMatchObject({ target: "example.com", idempotency_key: expect.any(String) });

    await waitFor(() => expect(screen.getByRole("button", { name: /example.com/ })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: /example.com/ }));
    await waitFor(() => expect(fetch).toHaveBeenCalledWith(`/api/assessments/${assessmentId}`, expect.anything()));
    expect(screen.getByText("76 / 100")).toBeTruthy();
  });

  it("explains the score and shows the findings behind it", async () => {
    const consistent = { ...detail, trust: { ...detail.trust, risk_score: 21.5, trust_score: 78.5 } };
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = String(input);
      let body: unknown = [];
      if (init?.method === "POST") body = consistent;
      else if (path.endsWith("/evidence")) body = { items: [] };
      else if (path.startsWith("/api/domain/") && path.endsWith("/findings")) {
        body = [{ id: "f-1", code: "NEW_DOMAIN", title: "New domain", severity: "medium", rationale: "Rationale", is_anomaly: false }];
      } else if (path.startsWith("/api/behavior/")) {
        body = { analysis_id: detail.modules[2].analysis_id, analysis: { findings: [] } };
      } else if (path.startsWith("/api/reputation/")) {
        body = { analysis_id: detail.modules[3].analysis_id, sources: [], module_result: { findings: [] } };
      }
      return { ok: true, status: 200, json: async () => body } as Response;
    }));
    render(<AssessmentWorkspace onExit={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("Domain or HTTP(S) URL"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Run all four modules" }));

    const explanation = await screen.findByRole("region", { name: "Trust score explanation" });
    expect(explanation.textContent).toContain("The largest contribution came from the Reputation module");
    const evidence = screen.getByRole("region", { name: "Findings and evidence" });
    await waitFor(() => expect(evidence.textContent).toContain("New domain"));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("names the module that prevents a shared score", async () => {
    const modules = detail.modules.map(item => item.module === "behavior"
      ? { ...item, analysis_id: null, persistence_status: "not_attempted", execution_status: "timed_out",
          collection_status: null, data_quality: "insufficient", risk_score: null, error_code: "timeout" }
      : item);
    const blocked = { ...detail, status: "partial", modules, trust: {
      status: "not_assessable", risk_score: null, trust_score: null, confidence_score: null, score_model_version: null,
    } };
    vi.stubGlobal("fetch", vi.fn(async (_: RequestInfo | URL, init?: RequestInit) =>
      ({ ok: true, status: 200, json: async () => init?.method === "POST" ? blocked : [] }) as Response));
    render(<AssessmentWorkspace onExit={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("Domain or HTTP(S) URL"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Run all four modules" }));
    const explanation = await screen.findByRole("region", { name: "Trust score explanation" });
    expect(explanation.textContent).toMatch(/Behavior.*did not complete in time/);
    expect(screen.queryByText(/No usable risk result was found/)).toBeNull();
  });

  it.each(["1.1.0-provisional", "1.2.0-provisional"])("keeps provisional status details out of the visible result and history: %s", async version => {
    const trust = { ...detail.trust, risk_score: 21, trust_score: 79, score_model_version: version };
    const modules = detail.modules.map(item => item.module === "reputation" ? { ...item, risk_score: null } : item);
    vi.stubGlobal("fetch", vi.fn(async (_: RequestInfo | URL, init?: RequestInit) => ({
      ok: true, status: 200,
      json: async () => init?.method === "POST" ? { ...detail, trust, modules } : [{ ...summary, trust }],
    }) as Response));
    render(<AssessmentWorkspace onExit={vi.fn()} />);
    expect((await screen.findByRole("button", { name: /example.com/ })).textContent).toContain("Trust: 79 / 100");
    fireEvent.change(screen.getByLabelText("Domain or HTTP(S) URL"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Run all four modules" }));
    expect(await screen.findByText("Trust score")).toBeTruthy();
    expect(screen.queryByText("1.1.0-provisional")).toBeNull();
    expect(screen.queryByText(/provisional|threat sources/i)).toBeNull();
    expect(screen.queryByText(/threat sources/i)).toBeNull();
  });

  it("keeps live results visible when the common snapshot could not be saved", async () => {
    const unsaved = { ...detail, error_code: "storage_failed" };
    const fetch = vi.fn(async (_: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "POST") {
        return { ok: true, status: 200, json: async () => unsaved } as Response;
      }
      return { ok: true, status: 200, json: async () => [] } as Response;
    });
    vi.stubGlobal("fetch", fetch);

    render(<AssessmentWorkspace onExit={vi.fn()} />);
    await screen.findByText(content => content.includes("No unified assessments have been saved yet."));
    fireEvent.change(screen.getByLabelText("Domain or HTTP(S) URL"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Run all four modules" }));

    const warning = await screen.findByRole("alert");
    expect(warning.textContent).toContain("Module analyses are complete");
    expect(screen.getByText("76 / 100")).toBeTruthy();
    expect(screen.getAllByText("Saved").length).toBe(4);
    expect(screen.getAllByText("Sufficient").length).toBe(4);
  });

  it("rejects invalid/private target input before the API call", async () => {
    const fetch = vi.fn(async () => ({ ok: true, status: 200, json: async () => [] } as Response));
    vi.stubGlobal("fetch", fetch);
    render(<AssessmentWorkspace onExit={vi.fn()} />);
    await screen.findByText(content => content.includes("No unified assessments have been saved yet."));
    fireEvent.change(screen.getByLabelText("Domain or HTTP(S) URL"), {
      target: { value: "https://example.com/?token=private" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Run all four modules" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(fetch).toHaveBeenCalledTimes(1); // Only the initial history request.
  });
});
