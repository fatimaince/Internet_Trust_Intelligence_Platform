import type { AnalysisView, AnalysisStatus } from "../types/api.ts";
import { ApiError } from "./apiClient.ts";
import { PollTimeoutError, pollAnalysis } from "./poll.ts";

const view = (status: AnalysisStatus): AnalysisView => ({
  id: "x", domain: "example.com", status, risk: { score: null, level: null, assessment_status: null }, confidence: { score: null, level: null }, links: {},
});
function clock() {
  let t = 0;
  const sleeps: number[] = [];
  return { now: () => t, sleep: async (ms: number) => { sleeps.push(ms); t += ms; }, sleeps };
}
const script = (items: (AnalysisView | Error)[]) => {
  let i = 0;
  return async () => { const it = items[Math.min(i++, items.length - 1)]!; if (it instanceof Error) throw it; return it; };
};

describe("pollAnalysis", () => {
  it("polls until completion with backoff and calls onUpdate", async () => {
    const c = clock(); const seen: string[] = [];
    const r = await pollAnalysis(script([view("pending"), view("running"), view("running"), view("completed")]),
      { sleep: c.sleep, now: c.now, onUpdate: (a) => seen.push(a.status) });
    expect(r.status).toBe("completed");
    expect(seen).toEqual(["pending", "running", "running", "completed"]);
    expect(c.sleeps).toEqual([1000, 1500, 2250]);
  });
  it("does not exceed the maximum wait interval", async () => {
    const c = clock();
    await pollAnalysis(script([...Array(8).fill(view("running")), view("completed")]), { sleep: c.sleep, now: c.now });
    expect(Math.max(...c.sleeps)).toBe(4000);
  });
  it("treats failed as a terminal status", async () => {
    expect((await pollAnalysis(script([view("failed")]), { sleep: clock().sleep })).status).toBe("failed");
  });
  it("tolerates transient network and 5xx errors and resets the counter after success", async () => {
    const c = clock();
    const net = new ApiError(0, "network_error", "x"); const s502 = new ApiError(502, "http_502", "x");
    const r = await pollAnalysis(script([net, s502, view("running"), net, net, view("completed")]), { sleep: c.sleep, now: c.now });
    expect(r.status).toBe("completed");
  });
  it("throws after too many consecutive transient errors", async () => {
    const net = new ApiError(0, "network_error", "x");
    const e = await pollAnalysis(script([net]), { sleep: clock().sleep, maxTransientErrors: 2 }).catch((x) => x);
    expect(e.code).toBe("network_error");
  });
  it("throws permanent 401, 404, and 422 errors immediately", async () => {
    for (const status of [401, 404, 422]) {
      let calls = 0;
      const e = await pollAnalysis(async () => { calls++; throw new ApiError(status, `http_${status}`, "x"); }, { sleep: clock().sleep }).catch((x) => x);
      expect(e.status).toBe(status);
      expect(calls).toBe(1);
    }
  });
  it("throws on timeout", async () => {
    const c = clock();
    const e = await pollAnalysis(script([view("running")]), { sleep: c.sleep, now: c.now, timeoutMs: 5000 }).catch((x) => x);
    expect(e instanceof PollTimeoutError).toBeTruthy();
  });
  it("throws AbortError when cancelled", async () => {
    const ctrl = new AbortController();
    const e = await pollAnalysis(async () => { ctrl.abort(); return view("running"); }, { signal: ctrl.signal }).catch((x) => x);
    expect(e.name).toBe("AbortError");
  });
});
