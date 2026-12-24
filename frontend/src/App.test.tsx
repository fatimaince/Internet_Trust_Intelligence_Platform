import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import App from "./App";

vi.mock("./services/api", () => ({
  getHealth: vi.fn().mockResolvedValue({ status: "ok", supabase_configured: true }),
  getDatabaseHealth: vi.fn().mockResolvedValue({ ok: true }),
  getAnalyses: vi.fn().mockResolvedValue([]),
  getAnalysis: vi.fn(),
  getFindings: vi.fn(),
  getEvidence: vi.fn(),
  getNetwork: vi.fn(),
  startAnalysis: vi.fn(),
}));

describe("Infrastructure Analysis UI", () => {
  beforeEach(() => vi.clearAllMocks());

  it("renders the domain analysis workspace", async () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: "Infrastructure Analysis" })).toBeTruthy();
    expect(screen.getByPlaceholderText("example.com")).toBeTruthy();
    expect(await screen.findByText("Henüz bir analiz seçilmedi")).toBeTruthy();
  });
});
