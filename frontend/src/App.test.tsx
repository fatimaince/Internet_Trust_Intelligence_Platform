import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import App from "./App";
import { getAnalyses, getAnalysis, getEvidence, getFindings, getNetwork, startAssessment } from "./services/api";

vi.mock("./modules/infrastructure/services/api.ts", () => ({
  api: {
    listAnalyses: vi.fn().mockResolvedValue([]),
    analyze: vi.fn(),
    getAnalysis: vi.fn(),
    getFindings: vi.fn().mockResolvedValue([]),
    getEvidence: vi.fn().mockResolvedValue({ items: [], source_summary: [] }),
    getNetwork: vi.fn().mockResolvedValue([]),
    getModuleResult: vi.fn(),
  },
}));

vi.mock("./services/api", () => ({
  getHealth: vi.fn().mockResolvedValue({ status: "ok", supabase_configured: true }),
  getDatabaseHealth: vi.fn().mockResolvedValue({ ok: true }),
  getAnalyses: vi.fn().mockResolvedValue([]),
  getAnalysis: vi.fn(),
  getFindings: vi.fn().mockResolvedValue([]),
  getEvidence: vi.fn().mockResolvedValue({ items: [], source_summary: [] }),
  getNetwork: vi.fn().mockResolvedValue([]),
  startAssessment: vi.fn(),
  request: vi.fn().mockResolvedValue([]),
}));

const savedAnalysis = {
  id: "02aa5b93-1f7a-4c05-8b0c-7d49551975e1",
  domain: "github.com",
  status: "completed",
  created_at: "2026-12-26T15:52:43.000Z",
  completed_at: "2026-12-26T15:52:45.000Z",
  risk: { score: 0, level: "low", assessment_status: "assessed" },
  confidence: { score: 100, level: "high" },
  score_model_version: "1.0",
  summary: "Gerçek analiz tamamlandı.",
  links: {},
};

describe("Infrastructure Analysis UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(getAnalyses).mockResolvedValue([]);
    vi.mocked(getFindings).mockResolvedValue([]);
    vi.mocked(getEvidence).mockResolvedValue({ items: [], source_summary: [] });
    vi.mocked(getNetwork).mockResolvedValue([]);
  });

  it("renders the domain analysis workspace", async () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: "Trust Intelligence" })).toBeTruthy();
    expect(screen.getByPlaceholderText("example.com")).toBeTruthy();
    expect(await screen.findByText("Her domain bir hikâye anlatır.")).toBeTruthy();
  });

  it("runs one shared assessment and preserves an unavailable aggregate score", async () => {
    vi.mocked(startAssessment).mockResolvedValue({
      assessment_id: "assessment-1", display_target: "example.com", target_type: "domain",
      status: "partial", started_at: null, completed_at: null, error_code: null,
      trust: { status: "not_calculated", risk_score: null, trust_score: null, confidence_score: null, score_model_version: null },
      modules: [],
    });
    render(<App />);
    fireEvent.change(screen.getByLabelText("Analiz edilecek alan adı"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: /ANALİZİ BAŞLAT/ }));
    expect(await screen.findByText(/Ortak skor henüz hesaplanmadı/)).toBeTruthy();
    expect(startAssessment).toHaveBeenCalledTimes(1);
    expect(startAssessment).toHaveBeenCalledWith("example.com");
  });

  it("automatically opens the latest saved analysis", async () => {
    vi.mocked(getAnalyses).mockResolvedValue([savedAnalysis]);
    vi.mocked(getAnalysis).mockResolvedValue(savedAnalysis);

    render(<App />);

    expect((await screen.findAllByText("github.com")).length).toBeGreaterThan(0);
    expect(await screen.findByRole("img", { name: "Risk puanı 0 / 100" })).toBeTruthy();
    expect(screen.getByText("100/100")).toBeTruthy();
  });

  it("explains risk scores and findings in plain Turkish", async () => {
    vi.mocked(getAnalyses).mockResolvedValue([savedAnalysis]);
    vi.mocked(getAnalysis).mockResolvedValue(savedAnalysis);
    vi.mocked(getFindings).mockResolvedValue([
      {
        id: "finding-profile",
        code: "INFRA_PROFILE",
        title: "Altyapı özeti",
        category: "characteristic",
        severity: "info",
        is_anomaly: false,
        rationale: "2 IP, 1 ASN ve 1 BGP prefix görüldü.",
        entity: "trendyol.com",
        affected: ["AS13335"],
        basis: [],
        details: {}
      },
      {
        id: "finding-baseline",
        code: "NO_BASELINE",
        title: "Karşılaştırma için baseline yok",
        category: "data_quality",
        severity: "info",
        is_anomaly: false,
        rationale: "Bu alan adı için önceki analiz bulunamadı.",
        entity: "trendyol.com",
        affected: [],
        basis: [],
        details: {}
      },
      {
        id: "finding-ipv6",
        code: "NO_IPV6",
        title: "IPv6 kaydı yok",
        category: "characteristic",
        severity: "info",
        is_anomaly: false,
        rationale: "Yalnızca IPv4 kaydı var.",
        entity: "trendyol.com",
        affected: [],
        basis: [],
        details: {}
      }
    ]);

    render(<App />);

    expect(await screen.findByText("Bu taramada risk puanı oluşturan bir işaret bulunmadı")).toBeTruthy();
    expect(screen.getByText(/kesinlikle güvenli olduğunu garanti etmez/i)).toBeTruthy();
    expect(screen.getByText(/doğruluk yüzdesi değildir/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /Indicators/ }));
    expect(await screen.findByText("Karşılaştırma yapacak eski kayıt yok")).toBeTruthy();
    expect(screen.getByText(/Bu alan adı için karşılaştırmaya uygun/i)).toBeTruthy();
    expect(screen.getAllByText("Ne yapmalıyım?").length).toBe(3);
  });

  it("shows the implemented infrastructure navigation without inventing unavailable modules", async () => {
    render(<App />);
    expect(screen.getByRole("button", { name: /Unified Assessment/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /IP \/ ASN Analysis/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Infrastructure Analysis/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Evidence/ })).toBeTruthy();
    const reputation = screen.getByRole("button", { name: /Reputation Analysis/ });
    fireEvent.change(screen.getByLabelText("Analiz edilecek alan adı"), { target: { value: "example.test" } });
    fireEvent.click(reputation);
    expect(reputation.getAttribute("aria-current")).toBe("page");
    expect(await screen.findByRole("heading", { name: "Reputation Analysis" })).toBeTruthy();
    expect((screen.getByLabelText("Analiz edilecek domain, URL veya IP") as HTMLInputElement).value).toBe("example.test");
    expect(screen.getByRole("button", { name: /Reports/ }).hasAttribute("disabled")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: /Unified Assessment/ }));
    expect(await screen.findByRole("heading", { name: "Ortak Güven Değerlendirmesi" })).toBeTruthy();
  });

  it("opens the ZIP's Infrastructure workspace and can return to the multi-module dashboard", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /Infrastructure Analysis/ }));
    expect(await screen.findByRole("heading", { name: "Hangi alan adını inceleyelim?" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Analiz geçmişi" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Ana çalışma alanına dön/ }));
    expect(await screen.findByRole("heading", { name: "Trust Intelligence" })).toBeTruthy();
  });

  it("closes the shared menu on escape, outside press and module selection", async () => {
    render(<App />);
    const toggle = screen.getByRole("button", { name: "Menüyü aç" });
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(document.activeElement).toBe(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    fireEvent.pointerDown(document.body);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    const behavior = screen.getByRole("button", { name: /Behavior Analysis/ });
    fireEvent.click(behavior);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(behavior.getAttribute("aria-current")).toBe("page");
    expect(await screen.findByRole("heading", { name: "Behavior Analysis" })).toBeTruthy();
  });

  it("opens Behavior Analysis inside the shared dashboard shell", async () => {
    render(<App />);
    fireEvent.change(screen.getByLabelText("Analiz edilecek alan adı"), { target: { value: "example.test" } });
    fireEvent.click(screen.getByRole("button", { name: /Behavior Analysis/ }));
    expect(await screen.findByRole("heading", { name: "Behavior Analysis" })).toBeTruthy();
    expect((screen.getByLabelText("Analiz edilecek URL veya domain") as HTMLInputElement).value).toBe("example.test");
  });
});
