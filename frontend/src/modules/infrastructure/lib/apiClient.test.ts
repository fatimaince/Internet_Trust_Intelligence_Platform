import { ApiClient, ApiError } from "./apiClient.ts";

interface Call { url: string; init: RequestInit | undefined }
function fakeFetch(handler: (c: Call) => { status?: number; body?: unknown; text?: string; headers?: Record<string, string> } | Error) {
  const calls: Call[] = [];
  const fn = async (url: string, init?: RequestInit): Promise<Response> => {
    const c = { url, init }; calls.push(c);
    const r = handler(c);
    if (r instanceof Error) throw r;
    const text = r.text ?? (r.body === undefined ? "" : JSON.stringify(r.body));
    return new Response(text, { status: r.status ?? 200, headers: r.headers });
  };
  return { fn, calls };
}

describe("ApiClient", () => {
  it("sends analyze as POST JSON without an API key header", async () => {
    const { fn, calls } = fakeFetch(() => ({ status: 202, body: { analysis_id: "x", domain: "example.com", status: "pending", reused: false, links: {} } }));
    const r = await new ApiClient("", fn).analyze("example.com");
    expect(r.analysis_id).toBe("x");
    expect(calls[0]?.url).toBe("/api/infrastructure/analyze");
    expect(calls[0]?.init?.method).toBe("POST");
    expect(calls[0]?.init?.body).toBe('{"domain":"example.com"}');
    const headers = JSON.stringify(calls[0]?.init?.headers).toLowerCase();
    expect(headers).not.toContain("x-api-key");
  });
  it("omits undefined and empty query parameters", async () => {
    const { fn, calls } = fakeFetch(() => ({ body: [] }));
    const c = new ApiClient("http://api.test/", fn);
    await c.listAnalyses({ domain: "example.com", limit: 5 });
    await c.getFindings("id1", { severity: "low", anomaliesOnly: true });
    await c.getFindings("id1", { anomaliesOnly: false });
    await c.getAnalysis("id1", { include: ["breakdown", "features"] });
    await c.getAnalysis("id1");
    expect(calls.map((x) => x.url)).toEqual([
      "http://api.test/api/infrastructure/analyses?domain=example.com&limit=5",
      "http://api.test/api/infrastructure/analyses/id1/findings?severity=low&anomalies_only=true",
      "http://api.test/api/infrastructure/analyses/id1/findings",
      "http://api.test/api/infrastructure/analyses/id1?include=breakdown%2Cfeatures",
      "http://api.test/api/infrastructure/analyses/id1",
    ]);
  });
  it("converts error envelopes to ApiError with code, message, details, and Retry-After", async () => {
    const { fn } = fakeFetch(() => ({ status: 429, body: { error: { code: "too_many_active_analyses", message: "Too many active analyses", details: [1] } }, headers: { "Retry-After": "30" } }));
    const e = await new ApiClient("", fn).analyze("a.com").catch((x) => x);
    expect(e instanceof ApiError).toBeTruthy();
    expect(e.status).toBe(429);
    expect(e.code).toBe("too_many_active_analyses");
    expect(e.message).toBe("Too many active analyses");
    expect(e.details).toEqual([1]);
    expect(e.retryAfterSeconds).toBe(30);
  });
  it("handles non-JSON error bodies and empty responses", async () => {
    const html = await new ApiClient("", fakeFetch(() => ({ status: 502, text: "<html>Bad Gateway</html>" })).fn).getNetwork("i").catch((x) => x);
    expect(html.code).toBe("http_502");
    expect(html.message).toMatch(/Server error/);
    const empty = await new ApiClient("", fakeFetch(() => ({ status: 200, text: "" })).fn).getNetwork("i").catch((x) => x);
    expect(empty.code).toBe("invalid_response");
  });
  it("maps network errors and preserves AbortError cancellation", async () => {
    const net = await new ApiClient("", fakeFetch(() => new TypeError("Failed to fetch")).fn).getNetwork("i").catch((x) => x);
    expect(net.status).toBe(0);
    expect(net.code).toBe("network_error");
    const abort = await new ApiClient("", fakeFetch(() => Object.assign(new Error("x"), { name: "AbortError" })).fn).getNetwork("i").catch((x) => x);
    expect(abort.name).toBe("AbortError");
  });
});
