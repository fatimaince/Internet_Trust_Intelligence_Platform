import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import BehaviorWorkspace from "./BehaviorWorkspace";
import { analyzeBehavior, getSavedBehavior } from "./services/api";
import type { BehaviorAnalyzeResponse } from "./types/api";

vi.mock("./services/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./services/api")>();
  return { ...actual, analyzeBehavior: vi.fn(), getSavedBehavior: vi.fn() };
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

  it("submits a target and renders the API response with an older API response", async () => {
    vi.mocked(analyzeBehavior).mockResolvedValue(result);
    render(<BehaviorWorkspace />);

    fireEvent.change(screen.getByRole("textbox", { name: "Analiz edilecek URL veya domain" }), {
      target: { value: "https://example.com/" },
    });
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını analiz et/ }));

    expect(await screen.findByText("HTTPS kullanılıyor")).toBeTruthy();
    expect(screen.getByText("200")).toBeTruthy();
    expect(screen.getByText("210 ms")).toBeTruthy();
    expect(screen.getByText("31.536.000 sn · 365 gün")).toBeTruthy();
    const technical = screen.getByText("Teknik ayrıntılar").closest("details")!;
    expect(technical.open).toBe(false);
    fireEvent.click(screen.getByText("Teknik ayrıntılar"));
    expect(technical.open).toBe(true);
    expect(technical.textContent).toContain(result.collection_id);
    expect(technical.textContent).toContain(result.assessment_id);
    expect(screen.getByText("https://example.com/old")).toBeTruthy();
    expect(screen.getByText("Kayıt durumu bilinmiyor")).toBeTruthy();
    expect(analyzeBehavior).toHaveBeenCalledWith("https://example.com/");
  });

  it("uses the dashboard target and distinguishes collection and storage", async () => {
    vi.mocked(analyzeBehavior).mockResolvedValue({
      ...result, persistence_status: "failed", risk_score: 10, confidence_score: 88,
      confidence_checks: { complete: true, response: true, timing: true, protocol: true,
        redirects: true, content_type: true, hsts: true, csp: false },
      risk_contributions: { HSTS_NOT_EFFECTIVE: 10 },
      analysis: { ...result.analysis, findings: [{
        ...result.analysis.findings[0], code: "HSTS_NOT_EFFECTIVE", title: "HSTS etkin değil",
        basis: [{ feature: "hsts_header", value: "private-data" }],
      }] },
    });
    render(<BehaviorWorkspace initialTarget="example.com" />);
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını/ }));
    expect(screen.getByRole("status")).toBeTruthy();
    expect(await screen.findByText("Kayıt doğrulanamadı")).toBeTruthy();
    expect(screen.getByText("10").textContent).toBe("10 / 100");
    expect(screen.getByText("+10 puan")).toBeTruthy();
    expect(screen.getByText("88").textContent).toBe("88 / 100");
    expect(screen.getByText("7 / 8 kontrol tamamlandı")).toBeTruthy();
    expect(screen.getByText("CSP kontrolü · Eksik")).toBeTruthy();
    expect(screen.getByText(/sonraki ziyaretlerde/)).toBeTruthy();
    expect(screen.queryByText(/private-data/)).toBeNull();
    expect(analyzeBehavior).toHaveBeenCalledWith("example.com");
  });

  it("distinguishes unavailable observations from absent headers and zero risk", async () => {
    vi.mocked(analyzeBehavior).mockResolvedValue({
      ...result, collection_status: "failed", persistence_status: "saved", risk_score: null,
      normalized_data: { ...result.normalized_data, status_code: null, response_time_seconds: null,
        https_enabled: null, redirect_count: 0, redirect_chain: [],
        security_headers: { hsts_header: null, hsts_max_age: null, csp_header: null } },
      analysis: { ...result.analysis, findings: [] },
    });
    render(<BehaviorWorkspace initialTarget="example.test" />);
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını/ }));
    expect(await screen.findByText("Değerlendirilemedi")).toBeTruthy();
    expect(screen.getByText("Veritabanına kaydedildi")).toBeTruthy();
    expect(screen.getByText("Veri yok")).toBeTruthy();
    expect(screen.queryByText("Yok")).toBeNull();
    expect(screen.queryByText("Yönlendirme zinciri")).toBeNull();
    expect(screen.queryByText("0 ms")).toBeNull();
  });

  it.each([
    [403, null, "Erişim reddedildi"],
    [503, null, "Hizmet geçici olarak kullanılamıyor"],
    [null, "tls_certificate_invalid", "TLS sertifikası doğrulanamadı"],
    [null, "collection_timeout", "HTTP toplama süresi doldu"],
    [200, "body_limit", "1 MB sınırını aştı"],
  ] as const)("explains HTTP scope %s %s", async (status, error, message) => {
    vi.mocked(analyzeBehavior).mockResolvedValue({
      ...result, collection_error: error,
      collection_status: status == null ? "failed" : error ? "partial" : "success",
      normalized_data: { ...result.normalized_data, status_code: status, page_title: null },
    });
    render(<BehaviorWorkspace initialTarget="example.test" />);
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını/ }));
    expect(await screen.findByText(new RegExp(message))).toBeTruthy();
    expect(screen.getByText(/HTML meta etiketi kapsam dışıdır/)).toBeTruthy();
    if (error === "body_limit") expect(screen.getByText("Belirlenemedi")).toBeTruthy();
  });

  it("lists risk contributions first without mutating the response", async () => {
    const findings = [result.analysis.findings[0], {
      ...result.analysis.findings[0], code: "CSP_MISSING", title: "CSP eksik",
    }];
    vi.mocked(analyzeBehavior).mockResolvedValue({
      ...result, analysis: { ...result.analysis, findings }, risk_score: 5,
      risk_contributions: { CSP_MISSING: 5 },
    });
    render(<BehaviorWorkspace initialTarget="example.test" />);
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını/ }));
    expect((await screen.findAllByRole("article"))[0].textContent).toContain("CSP eksik");
    expect(findings[0].code).toBe("HTTPS_ENABLED");
  });

  it("does not offer retry or expose server details for forbidden requests", async () => {
    vi.mocked(analyzeBehavior).mockRejectedValueOnce(Object.assign(new Error("internal host"), { status: 403 }));
    render(<BehaviorWorkspace initialTarget="example.test" />);
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını/ }));
    expect((await screen.findByRole("alert")).textContent).toContain("erişim izninizi");
    expect(screen.queryByText(/internal host/)).toBeNull();
    expect(screen.queryByText("Tekrar dene")).toBeNull();
  });

  it("rejects unsupported schemes locally", async () => {
    render(<BehaviorWorkspace initialTarget="ftp://example.com" />);
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını/ }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(analyzeBehavior).not.toHaveBeenCalled();
  });

  it("shows API errors without inventing a result", async () => {
    vi.mocked(analyzeBehavior).mockRejectedValueOnce(new Error("private connection details")).mockResolvedValueOnce(result);
    render(<BehaviorWorkspace />);
    fireEvent.change(screen.getByRole("textbox", { name: "Analiz edilecek URL veya domain" }), {
      target: { value: "http://127.0.0.1/" },
    });
    fireEvent.click(screen.getByRole("button", { name: /HTTP davranışını analiz et/ }));
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.queryByText(/private connection/)).toBeNull();
    expect(screen.getAllByText("Analiz tamamlanamadı")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Tekrar dene" }));
    expect(await screen.findByText("210 ms")).toBeTruthy();
  });
});

describe("Saved Behavior reports", () => {
  beforeEach(() => vi.clearAllMocks());

  it.each(["analysis_id", "assessment_id"] as const)("opens by %s without analyzing", async key => {
    const saved = {
      module: "behavior" as const, snapshot: true as const, persistence_status: "saved" as const,
      analysis_id: "71aca4db-6e04-4e01-9179-bf7201dca69c",
      assessment_id: result.assessment_id, collection_id: result.collection_id,
      target: "https://example.com", collection_status: "success" as const,
      risk_score: 0, score_model_version: "1.0", risk_contributions: {},
      has_hsts: true, has_csp: null, confidence_score: 88,
      references: [{ code: "HTTPS_USED", finding_id: "finding-id", evidence_id: "evidence-id",
        description: "Son yanıt HTTPS üzerinden alındı" }],
      normalized_data: { status_code: 200, response_time_seconds: 0.21, https_enabled: true, redirect_count: 2 },
      analysis: {
        observed_at: result.analysis.observed_at, analyzed_at: result.analysis.analyzed_at,
        rules_version: "1.2", rules_evaluated: ["HTTPS_USED"],
        findings: [{ code: "HTTPS_USED", title: "HTTPS kullanıldı", category: "characteristic" as const,
          severity: "info" as const, is_anomaly: false }],
      },
    };
    vi.mocked(getSavedBehavior).mockResolvedValueOnce(saved);
    render(<BehaviorWorkspace initialTarget="other.test" />);
    fireEvent.click(screen.getByText("Kayıtlı raporu aç"));
    fireEvent.change(screen.getByLabelText("Kimlik türü"), { target: { value: key } });
    fireEvent.change(screen.getByLabelText("Kayıt kimliği"), { target: { value: saved[key] } });
    fireEvent.click(screen.getByText("Raporu aç"));
    expect(await screen.findByText("KAYITLI DAVRANIŞ RAPORU")).toBeTruthy();
    expect(getSavedBehavior).toHaveBeenCalledWith(key, saved[key]);
    expect(analyzeBehavior).not.toHaveBeenCalled();
    expect(screen.getByText("HTTPS kullanıldı")).toBeTruthy();
    expect(screen.getByText("0").textContent).toBe("0 / 100");
    expect(screen.getByText("88").textContent).toBe("88 / 100");
    fireEvent.click(screen.getByText("Kayıtlı HTTP kanıtı"));
    expect(screen.getByText(/Kanıt kimliği · evidence-id/)).toBeTruthy();
    expect(screen.getByText("210 ms")).toBeTruthy();
    expect(screen.queryByText("Başlık yok")).toBeNull();
    expect(screen.queryByText("Yönlendirme zinciri")).toBeNull();
  });

  it("does not start a live analysis when a saved report is missing", async () => {
    vi.mocked(getSavedBehavior).mockRejectedValueOnce(Object.assign(new Error("private"), { status: 404 }));
    render(<BehaviorWorkspace initialTarget="example.test" />);
    fireEvent.click(screen.getByText("Kayıtlı raporu aç"));
    fireEvent.change(screen.getByLabelText("Kayıt kimliği"), { target: { value: result.assessment_id } });
    fireEvent.click(screen.getByText("Raporu aç"));
    expect((await screen.findByRole("alert")).textContent).toContain("kaydı bulunamadı");
    expect(screen.queryByText("Tekrar dene")).toBeNull();
    expect(analyzeBehavior).not.toHaveBeenCalled();
  });
});
