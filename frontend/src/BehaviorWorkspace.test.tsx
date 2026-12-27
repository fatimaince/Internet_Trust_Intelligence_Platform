import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import BehaviorWorkspace from "./BehaviorWorkspace";
import { analyzeBehavior, type BehaviorAnalyzeResponse } from "./services/api";

vi.mock("./services/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./services/api")>();
  return { ...actual, analyzeBehavior: vi.fn() };
});

const result: BehaviorAnalyzeResponse = {
  module: "behavior" as const,
  collection_id: "7e8d3dc4-9f3d-4a5f-8d6f-0e6ef912b4f0",
  assessment_id: "9f8b7a8c-4a54-460c-b30c-0f2f1f20ad16",
  target: "https://example.com/",
  collection_status: "success" as const,
  collected_at: "2026-12-26T12:00:00Z",
  collection_error: null,
  normalized_data: {
    status_code: 200,
    response_time_seconds: 0.21,
    https_enabled: true,
    redirect_count: 1,
    redirect_chain: [{ from: "https://example.com/old", status_code: 301, to: "https://example.com/" }],
    content_type: { media_type: "text/html", canonical: "text/html; charset=utf-8", parameters: { charset: "utf-8" } },
    page_title: "Example site",
    security_headers: { hsts_header: "max-age=31536000", hsts_max_age: "31536000", csp_header: "default-src 'self'" },
  },
  features: { uses_https: true },
  analysis: {
    target: "https://example.com/",
    observed_at: "2026-12-26T12:00:00Z",
    analyzed_at: "2026-12-26T12:00:01Z",
    rules_version: "1.1",
    rules_evaluated: ["HTTPS_ENABLED"],
    findings: [{
      code: "HTTPS_ENABLED", title: "HTTPS kullanılıyor", category: "characteristic", severity: "info",
      rationale: "Yanıt HTTPS üzerinden alındı.", entity: "https://example.com/", affected: [], basis: [], details: {}, is_anomaly: false,
    }],
  },
};

describe("BehaviorWorkspace", () => {
  beforeEach(() => vi.clearAllMocks());

  it("submits a target and renders the API response without a fabricated risk score", async () => {
    vi.mocked(analyzeBehavior).mockResolvedValue(result);
    render(<BehaviorWorkspace />);

    fireEvent.change(screen.getByRole("textbox", { name: "Analiz edilecek URL veya domain" }), {
      target: { value: "https://example.com/" },
    });
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını analiz et/ }));

    expect(await screen.findByText("HTTPS kullanılıyor")).toBeTruthy();
    expect(screen.getByText("200")).toBeTruthy();
    expect(screen.getByText("0.2100 s")).toBeTruthy();
    expect(screen.getByText("https://example.com/old")).toBeTruthy();
    expect(screen.getByText(/risk\/confidence skoru uydurulmaz/i)).toBeTruthy();
    expect(analyzeBehavior).toHaveBeenCalledWith("https://example.com/");
  });

  it("shows API errors without inventing a result", async () => {
    vi.mocked(analyzeBehavior).mockRejectedValue(new Error("Özel IP hedefleri analiz edilemez."));
    render(<BehaviorWorkspace />);
    fireEvent.change(screen.getByRole("textbox", { name: "Analiz edilecek URL veya domain" }), {
      target: { value: "http://127.0.0.1/" },
    });
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını analiz et/ }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByText("Özel IP hedefleri analiz edilemez.")).toBeTruthy();
  });
});
