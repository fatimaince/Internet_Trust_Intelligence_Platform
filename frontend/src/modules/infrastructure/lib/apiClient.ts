import type {
  AnalysisView, AnalyzeAccepted, Category, EvidenceResponse, EvidenceSource, FindingView, NetworkIp, Severity,
} from "../types/api.ts";
import type { ModuleResult } from "../types/integration.ts";

export class ApiError extends Error {
  status: number;
  code: string;
  details: unknown;
  retryAfterSeconds: number | null;
  constructor(status: number, code: string, message: string, details?: unknown, retryAfterSeconds: number | null = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;
export interface CallOptions { signal?: AbortSignal }

const isAbort = (e: unknown): boolean => (e as { name?: string } | null)?.name === "AbortError";

function defaultMessage(status: number): string {
  if (status === 401) return "Authentication failed.";
  if (status === 404) return "Resource not found.";
  if (status >= 500) return "Server error.";
  return `Request failed (HTTP ${status}).`;
}

export class ApiClient {
  baseUrl: string;
  fetchImpl: FetchLike;

  constructor(baseUrl = "", fetchImpl?: FetchLike) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetchImpl = fetchImpl ?? ((input, init) => fetch(input, init));
  }

  private async request<T>(method: string, path: string, opts: { query?: Record<string, string | number | boolean | undefined>; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(opts.query ?? {})) if (v !== undefined && v !== "") params.set(k, String(v));
    const qs = params.toString();
    const headers: Record<string, string> = { Accept: "application/json" };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";

    let res: Response;
    try {
      res = await this.fetchImpl(`${this.baseUrl}/api/infrastructure${path}${qs ? `?${qs}` : ""}`, {
        method, headers, body: opts.body === undefined ? undefined : JSON.stringify(opts.body), signal: opts.signal,
      });
    } catch (e) {
      if (isAbort(e)) throw e;
      throw new ApiError(0, "network_error", "Server is unreachable. Is the backend running?");
    }

    const text = await res.text();
    let data: unknown = null;
    if (text) { try { data = JSON.parse(text); } catch { data = null; } }
    const retryHeader = res.headers.get("retry-after");
    const retryAfter = retryHeader && /^\d+$/.test(retryHeader) ? Number(retryHeader) : null;

    if (!res.ok) {
      const err = (data as { error?: { code?: string; message?: string; details?: unknown } } | null)?.error;
      throw new ApiError(res.status, err?.code ?? `http_${res.status}`, err?.message ?? defaultMessage(res.status), err?.details, retryAfter);
    }
    if (data === null) throw new ApiError(res.status, "invalid_response", "The server returned an unexpected response.");
    return data as T;
  }

  analyze(domain: string, o: CallOptions = {}) {
    return this.request<AnalyzeAccepted>("POST", "/analyze", { body: { domain }, signal: o.signal });
  }
  listAnalyses(o: CallOptions & { domain?: string; limit?: number } = {}) {
    return this.request<AnalysisView[]>("GET", "/analyses", { query: { domain: o.domain, limit: o.limit }, signal: o.signal });
  }
  getAnalysis(id: string, o: CallOptions & { include?: ("breakdown" | "features")[] } = {}) {
    return this.request<AnalysisView>("GET", `/analyses/${id}`, { query: { include: o.include?.join(",") }, signal: o.signal });
  }
  getFindings(id: string, o: CallOptions & { severity?: Severity; category?: Category; anomaliesOnly?: boolean } = {}) {
    return this.request<FindingView[]>("GET", `/analyses/${id}/findings`, {
      query: { severity: o.severity, category: o.category, anomalies_only: o.anomaliesOnly ? true : undefined }, signal: o.signal });
  }
  getEvidence(id: string, o: CallOptions & { findingId?: string; source?: EvidenceSource } = {}) {
    return this.request<EvidenceResponse>("GET", `/analyses/${id}/evidence`, { query: { finding_id: o.findingId, source: o.source }, signal: o.signal });
  }
  getNetwork(id: string, o: CallOptions = {}) {
    return this.request<NetworkIp[]>("GET", `/analyses/${id}/network`, { signal: o.signal });
  }
  getModuleResult(id: string, o: CallOptions = {}) {
    return this.request<ModuleResult>("GET", `/analyses/${id}/module-result`, { signal: o.signal });
  }
}
