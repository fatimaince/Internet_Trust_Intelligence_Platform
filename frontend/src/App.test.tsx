import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import App from "./App";
import { getAnalyses, getAnalysis, getEvidence, getFindings, getNetwork } from "./services/api";

vi.mock("./services/api", () => ({
  getHealth: vi.fn().mockResolvedValue({ status: "ok", supabase_configured: true }),
  getDatabaseHealth: vi.fn().mockResolvedValue({ ok: true }),
  getAnalyses: vi.fn().mockResolvedValue([]),
  getAnalysis: vi.fn(),
  getFindings: vi.fn().mockResolvedValue([]),
  getEvidence: vi.fn().mockResolvedValue({ items: [], source_summary: [] }),
  getNetwork: vi.fn().mockResolvedValue([]),
  startAnalysis: vi.fn(),
  analyzeBehavior: vi.fn(),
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
    expect(screen.getByRole("heading", { name: "Domain Intelligence" })).toBeTruthy();
    expect(screen.getByPlaceholderText("example.com")).toBeTruthy();
    expect(await screen.findByText("Her domain bir hikâye anlatır.")).toBeTruthy();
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
    expect(screen.getByRole("button", { name: /IP \/ ASN Analysis/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Infrastructure Analysis/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Evidence/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Threat Intelligence/ }).hasAttribute("disabled")).toBe(true);
    expect(screen.getByRole("button", { name: /Reports/ }).hasAttribute("disabled")).toBe(true);
  });

  it("switches to infrastructure data without leaving the analysis workspace", async () => {
    vi.mocked(getAnalyses).mockResolvedValue([savedAnalysis]);
    vi.mocked(getAnalysis).mockResolvedValue(savedAnalysis);
    vi.mocked(getNetwork).mockResolvedValue([
      {
        ip: "192.0.2.10",
        version: 4,
        record_type: "A",
        ttl: 300,
        flags: [],
        asn: {
          lookup_status: "ok",
          asn: 64500,
          origin_asns: [64500],
          missing_fields: [],
          flags: [],
          org_name: "Example Network"
        }
      }
    ]);
    render(<App />);
    expect(await screen.findByText("github.com")).toBeTruthy();
    expect(await screen.findByRole("img", { name: "Risk puanı 0 / 100" })).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: /Infrastructure/ }));
    expect((await screen.findAllByText("Example Network")).length).toBeGreaterThan(0);
    expect(screen.getByText("192.0.2.10")).toBeTruthy();
  });

  it("opens Behavior Analysis inside the shared dashboard shell", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /Behavior Analysis/ }));
    expect(await screen.findByRole("heading", { name: "Behavior Analysis" })).toBeTruthy();
    expect(screen.getByText(/risk\/confidence skoru uydurulmaz/i)).toBeTruthy();
  });
});
