import type { AnalysisView } from "../types/api.ts";
import { ApiError } from "./apiClient.ts";

export class PollTimeoutError extends Error {
  constructor(message = "Analysis is taking longer than expected.") {
    super(message);
    this.name = "PollTimeoutError";
  }
}

export interface PollOptions {
  intervalMs?: number; // ilk bekleme
  maxIntervalMs?: number; // maximum backoff interval
  timeoutMs?: number;
  maxTransientErrors?: number; // number of consecutive transient errors to tolerate
  signal?: AbortSignal;
  onUpdate?: (a: AnalysisView) => void;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  now?: () => number;
}

const abortError = () => Object.assign(new Error("Request was cancelled."), { name: "AbortError" });

export function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(abortError());
    const t = setTimeout(() => { signal?.removeEventListener("abort", onAbort); resolve(); }, ms);
    const onAbort = () => { clearTimeout(t); reject(abortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const isTransient = (e: unknown): boolean => e instanceof ApiError && (e.status === 0 || e.status >= 500);

/** Polls until the analysis is `completed` or `failed`. Retries a limited number of times for transient network and 5xx errors. */
export async function pollAnalysis(fetchOnce: () => Promise<AnalysisView>, opts: PollOptions = {}): Promise<AnalysisView> {
  const { intervalMs = 1000, maxIntervalMs = 4000, timeoutMs = 120_000, maxTransientErrors = 3, signal, onUpdate } = opts;
  const sleep = opts.sleep ?? defaultSleep;
  const now = opts.now ?? Date.now;
  const start = now();
  let wait = intervalMs;
  let transient = 0;

  for (;;) {
    if (signal?.aborted) throw abortError();
    try {
      const a = await fetchOnce();
      transient = 0;
      onUpdate?.(a);
      if (a.status === "completed" || a.status === "failed") return a;
    } catch (e) {
      if (!isTransient(e) || ++transient > maxTransientErrors) throw e;
    }
    if (now() - start >= timeoutMs) throw new PollTimeoutError();
    await sleep(wait, signal);
    wait = Math.min(Math.round(wait * 1.5), maxIntervalMs);
  }
}
