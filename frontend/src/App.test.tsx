import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import App from "./App";
import { getAnalyses, getAnalysis, getEvidence, getFindings, getNetwork } from "./services/api";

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
  startAnalysis: vi.fn(),
  request: vi.fn(),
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
  summary: "Real analysis completed.",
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
    expect(screen.getByRole("heading", { name: "Internet Trust Intelligence" })).toBeTruthy();
    expect(screen.getByPlaceholderText("example.com")).toBeTruthy();
    expect(await screen.findByText("Every domain tells a story.")).toBeTruthy();
  });

  it("automatically opens the latest saved analysis", async () => {
    vi.mocked(getAnalyses).mockResolvedValue([savedAnalysis]);
    vi.mocked(getAnalysis).mockResolvedValue(savedAnalysis);

    render(<App />);

    expect((await screen.findAllByText("github.com")).length).toBeGreaterThan(0);
    expect(await screen.findByRole("img", { name: "Risk score 0 / 100" })).toBeTruthy();
    expect(screen.getByText("100/100")).toBeTruthy();
  });

  it("explains risk scores and findings in plain English", async () => {
    vi.mocked(getAnalyses).mockResolvedValue([savedAnalysis]);
    vi.mocked(getAnalysis).mockResolvedValue(savedAnalysis);
    vi.mocked(getFindings).mockResolvedValue([
      {
        id: "finding-profile",
        code: "INFRA_PROFILE",
        title: "Infrastructure summary",
        category: "characteristic",
        severity: "info",
        is_anomaly: false,
        rationale: "2 IP addresses, 1 ASN, and 1 BGP prefix were detected.",
        entity: "trendyol.com",
        affected: ["AS13335"],
        basis: [],
        details: {}
      },
      {
        id: "finding-baseline",
        code: "NO_BASELINE",
        title: "No baseline available for comparison",
        category: "data_quality",
        severity: "info",
        is_anomaly: false,
        rationale: "No previous analysis was found for this domain.",
        entity: "trendyol.com",
        affected: [],
        basis: [],
        details: {}
      },
      {
        id: "finding-ipv6",
        code: "NO_IPV6",
        title: "No IPv6 record found",
        category: "characteristic",
        severity: "info",
        is_anomaly: false,
        rationale: "Only an IPv4 record is available.",
        entity: "trendyol.com",
        affected: [],
        basis: [],
        details: {}
      }
    ]);

    render(<App />);

    expect(await screen.findByText("No risk-scoring indicators were found in this scan")).toBeTruthy();
    expect(screen.getByText(/cannot guarantee that the site is completely safe/i)).toBeTruthy();
    expect(screen.getByText(/not the probability that the site is safe/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: /Indicators/ }));
    expect(await screen.findByText("No historical baseline available")).toBeTruthy();
    expect(screen.getByText(/No completed scan is available for comparison/i)).toBeTruthy();
    expect(screen.getAllByText("What should I do?").length).toBe(3);
  });

  it("shows the implemented infrastructure navigation without inventing unavailable modules", async () => {
    render(<App />);
    expect(screen.getByRole("button", { name: /Unified Assessment/ })).toBeTruthy();
    expect(screen.queryByRole("button", { name: /IP \/ ASN Analysis/ })).toBeNull();
    expect(screen.getByRole("button", { name: /Infrastructure Analysis/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /Evidence/ })).toBeTruthy();
    const reputation = screen.getByRole("button", { name: /Reputation Analysis/ });
    fireEvent.change(screen.getByLabelText("Domain to analyze"), { target: { value: "example.test" } });
    fireEvent.click(reputation);
    expect(reputation.getAttribute("aria-current")).toBe("page");
    expect(await screen.findByRole("heading", { name: "Reputation Analysis" })).toBeTruthy();
    expect((screen.getByLabelText("Domain, URL, or IP to analyze") as HTMLInputElement).value).toBe("example.test");
    expect(screen.queryByRole("button", { name: /Reports/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Settings/ })).toBeNull();
  });

  it("opens the unified Infrastructure workspace and can return to the multi-module dashboard", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /Infrastructure Analysis/ }));
    expect(await screen.findByRole("heading", { name: "Which domain should we inspect?" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Infrastructure analysis history" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Back to workspace/ }));
    expect(await screen.findByRole("heading", { name: "Internet Trust Intelligence" })).toBeTruthy();
  });

  it("closes the shared menu on escape, outside press and module selection", async () => {
    render(<App />);
    const toggle = screen.getByRole("button", { name: "Open menu" });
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
    fireEvent.change(screen.getByLabelText("Domain to analyze"), { target: { value: "example.test" } });
    fireEvent.click(screen.getByRole("button", { name: /Behavior Analysis/ }));
    expect(await screen.findByRole("heading", { name: "Behavior Analysis" })).toBeTruthy();
    expect((screen.getByLabelText("URL or domain to analyze") as HTMLInputElement).value).toBe("example.test");
  });
});
