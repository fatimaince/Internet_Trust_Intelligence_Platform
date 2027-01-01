import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { AssessmentDetail, AssessmentModuleRun } from "../../types/integration";
import { request } from "../../services/api";
import SharedEvidence, { safeText } from "./index";

vi.mock("../../services/api", () => ({ request: vi.fn() }));

const MODULES = ["domain", "infrastructure", "behavior", "reputation"] as const;
type Name = (typeof MODULES)[number];

function run(module: Name, changes: Partial<AssessmentModuleRun> = {}): AssessmentModuleRun {
  return {
    assessment_id: "a-1", module_run_id: "run-" + module, module, analysis_id: "id-" + module,
    collection_ids: [], execution_status: "completed", collection_status: "success",
    persistence_status: "saved", data_quality: "sufficient", risk_score: 0, confidence_score: 90,
    score_model_version: "1.0", finding_ids: [], evidence_ids: [], error_code: null,
    started_at: null, completed_at: null, ...changes,
  };
}
function detail(modules = MODULES.map(name => run(name)), id = "a-1"): AssessmentDetail {
  return {
    assessment_id: id, target_type: "domain", display_target: "example.test", status: "completed",
    started_at: null, completed_at: null, error_code: null, modules,
    trust: { status: "not_calculated", risk_score: null, trust_score: null, confidence_score: null, score_model_version: null },
  };
}

const finding = (code: string, severity: string, title = code) =>
  ({ id: "f-" + code, code, title, severity, rationale: "Gerekçe " + code, is_anomaly: false });
const evidence = (code: string, changes = {}) => ({
  id: "e-" + code, finding_id: "f-" + code, finding_code: code, source: "dns", entity: "example.test",
  observed_at: "2027-01-01T10:00:00Z", description: "Kayıt " + code, severity: "info",
  raw: { secret: "raw-payload" }, ...changes,
});

let responses: Record<string, unknown>;
beforeEach(() => {
  responses = {
    "/api/domain/analyses/id-domain/findings": [finding("DOMAIN_NEW", "medium", "Yeni alan adı")],
    "/api/domain/analyses/id-domain/evidence": { items: [evidence("DOMAIN_NEW")], source_summary: [] },
    "/api/infrastructure/analyses/id-infrastructure/findings": [finding("NO_IPV6", "info", "IPv6 yok")],
    "/api/infrastructure/analyses/id-infrastructure/evidence": { items: [], source_summary: [] },
    "/api/behavior/analyses?analysis_id=id-behavior": {
      analysis_id: "id-behavior",
      analysis: { findings: [{ code: "NO_CSP", title: "CSP yok", category: "indicator", severity: "low", is_anomaly: false }] },
    },
    "/api/reputation/analyses/id-reputation": {
      analysis_id: "id-reputation", sources: ["virustotal", "openphish"],
      module_result: { module: "reputation", findings: [
        { code: "REP_MALICIOUS_VERDICT", title: "Malicious", rationale: "r", severity: "high", is_anomaly: false, evidence: [] },
      ] },
    },
  };
  vi.mocked(request).mockReset().mockImplementation(async (path: string) => {
    const value = responses[path];
    if (value instanceof Error) throw value;
    if (value === undefined) throw new Error("Beklenmeyen istek: " + path);
    return value as never;
  });
});

const titles = () => screen.queryAllByTestId("shared-finding").map(item => item.querySelector("h4")?.textContent);
const loaded = () => waitFor(() => expect(screen.queryByText(/yükleniyor/i)).toBeNull());

describe("SharedEvidence", () => {
  it("links saved Behavior evidence without another request", async () => {
    responses["/api/behavior/analyses?analysis_id=id-behavior"] = {
      analysis_id: "id-behavior", target: "example.test",
      analysis: { observed_at: "2027-01-01T10:00:00Z", findings: [finding("CSP_MISSING", "info")] },
      references: [{ code: "CSP_MISSING", finding_id: "f1", evidence_id: "e1", description: "CSP gözlenmedi" }],
    };
    render(<SharedEvidence detail={detail([run("behavior")])} />);
    await loaded();
    expect(screen.getByText("CSP gözlenmedi")).toBeTruthy();
    expect(request).toHaveBeenCalledTimes(1);
  });

  it("lists findings of all modules together, most severe first", async () => {
    render(<SharedEvidence detail={detail()} />);
    await loaded();
    expect(titles()).toEqual(["Zararlı kaynak kararı", "Yeni alan adı", "CSP yok", "IPv6 yok"]);
    expect(request).toHaveBeenCalledTimes(6);
  });

  it("shows linked evidence but never the raw payload", async () => {
    render(<SharedEvidence detail={detail()} />);
    const item = (await screen.findByText("Yeni alan adı")).closest("[data-testid]") as HTMLElement;
    expect(within(item).getByText("DNS kayıtları")).toBeTruthy();
    expect(within(item).getByText("Kayıt DOMAIN_NEW")).toBeTruthy();
    await loaded();
    expect(document.body.textContent).not.toContain("raw-payload");
  });

  it("says when a module does not store detailed evidence", async () => {
    render(<SharedEvidence detail={detail()} />);
    await loaded();
    expect(screen.getByText(/Behavior: .*ayrıntılı kanıt kaydetmiyor/)).toBeTruthy();
    const reputation = screen.getByText(/Reputation: .*ayrıntılı kanıt kaydetmiyor/);
    expect(reputation.textContent).toContain("VirusTotal, OpenPhish");
  });

  it("counts evidence that belongs to no listed finding", async () => {
    responses["/api/domain/analyses/id-domain/evidence"] = {
      items: [evidence("DOMAIN_NEW"), evidence("OTHER", { finding_id: null })],
    };
    render(<SharedEvidence detail={detail()} />);
    await loaded();
    expect(screen.getByText(/Domain: 1 kanıt listelenen bir bulguyla eşleşmedi/)).toBeTruthy();
  });

  it("keeps other modules visible and can retry when one fails", async () => {
    const path = "/api/reputation/analyses/id-reputation";
    const original = responses[path];
    responses[path] = new Error("private failure");
    render(<SharedEvidence detail={detail()} />);
    await loaded();
    expect(titles()).toHaveLength(3);
    expect(screen.getByRole("alert").textContent).toMatch(/Reputation.*yüklenemedi/);
    expect(document.body.textContent).not.toContain("private failure");
    responses[path] = original;
    fireEvent.click(screen.getByRole("button", { name: "Yeniden dene" }));
    expect(await screen.findByText("Zararlı kaynak kararı")).toBeTruthy();
    await loaded();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    ["a malformed list", "/api/domain/analyses/id-domain/findings", { items: [] }, "Domain"],
    ["another analysis", "/api/behavior/analyses?analysis_id=id-behavior", { analysis_id: "other", analysis: { findings: [] } }, "Behavior"],
  ])("treats %s as an error, not as an empty result", async (_, path, value, label) => {
    responses[path] = value;
    render(<SharedEvidence detail={detail()} />);
    await loaded();
    expect(screen.getByRole("alert").textContent).toContain(label);
  });

  it("does not request or hide a module without a saved report", async () => {
    const modules = MODULES.map(name => run(name, name === "domain" ? { analysis_id: null, execution_status: "failed" } : {}));
    render(<SharedEvidence detail={detail(modules)} />);
    await loaded();
    expect(screen.getByText(/Domain: Kayıtlı rapor yok/)).toBeTruthy();
    expect(vi.mocked(request).mock.calls.some(([path]) => path.includes("/domain/"))).toBe(false);
  });

  it("filters by module and severity", async () => {
    render(<SharedEvidence detail={detail()} />);
    await loaded();
    fireEvent.change(screen.getByLabelText("Modül"), { target: { value: "behavior" } });
    expect(titles()).toEqual(["CSP yok"]);
    fireEvent.change(screen.getByLabelText("Önem düzeyi"), { target: { value: "high" } });
    expect(titles()).toEqual([]);
    expect(screen.getByText("Bu filtrelere uyan bulgu yok.")).toBeTruthy();
  });

  it("does not present an empty result as safe", async () => {
    for (const path of Object.keys(responses)) {
      if (path.endsWith("/findings")) responses[path] = [];
      if (path.endsWith("/evidence")) responses[path] = { items: [] };
    }
    responses["/api/behavior/analyses?analysis_id=id-behavior"] = { analysis_id: "id-behavior", analysis: { findings: [] } };
    responses["/api/reputation/analyses/id-reputation"] = {
      analysis_id: "id-reputation", sources: [], module_result: { module: "reputation", findings: [] },
    };
    render(<SharedEvidence detail={detail()} />);
    await loaded();
    expect(screen.getByText(/Kayıtlı bulgu yok. Bu, adresin güvenli olduğunu kanıtlamaz/)).toBeTruthy();
  });

  it("drops results of the previous assessment", async () => {
    const view = render(<SharedEvidence detail={detail()} />);
    await loaded();
    const signal = vi.mocked(request).mock.calls[0][1]?.signal as AbortSignal;
    view.rerender(<SharedEvidence detail={detail([run("behavior", { analysis_id: null })], "a-2")} />);
    expect(signal.aborted).toBe(true);
    await loaded();
    expect(titles()).toEqual([]);
  });
});

describe("safeText", () => {
  it.each([
    ["https://user:pass@site.test/Pay?token=abc#frag", "https://site.test/Pay…"],
    ["site.test/Pay?token=abc", "site.test/Pay…"],
    ["Kayıt https://a.test/x?k=1 bulundu", "Kayıt https://a.test/x… bulundu"],
    ["v=spf1 include:mail.test ?all", "v=spf1 include:mail.test ?all"],
  ])("hides private URL parts in %s", (input, expected) => expect(safeText(input)).toBe(expected));
});
