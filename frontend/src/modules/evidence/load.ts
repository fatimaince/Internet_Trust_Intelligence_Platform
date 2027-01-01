import type { BehaviorReference } from "../behavior/types/api";
import { request } from "../../services/api";
import type { AssessmentModuleRun, Severity } from "../../types/integration";
import { findingText } from "../reputation/components/findingText";

export type ModuleName = AssessmentModuleRun["module"];
export interface SharedEvidenceItem {
  id: string; source: string | null; entity: string; observedAt: string; description: string;
}
export interface SharedFinding {
  key: string; module: ModuleName; code: string; title: string; rationale: string | null;
  severity: Severity; anomaly: boolean; evidence: SharedEvidenceItem[];
}
export interface ModuleEvidence {
  findings: SharedFinding[];
  /** false: modül yalnızca bulgu özetini saklıyor. */
  detailed: boolean;
  sources: string[];
  unlinked: number;
}

interface RawFinding { id?: string; code: string; title: string; severity: Severity; rationale?: string; is_anomaly?: boolean }
interface RawEvidence {
  id: string; finding_id?: string | null; finding_code?: string | null; source?: string | null;
  entity: string; observed_at: string; description: string;
}

/** URL içindeki kullanıcı bilgisi, sorgu ve fragment ekrana yazılmaz. */
export function safeText(value: string) {
  return value
    .replace(/(https?:\/\/)[^\s/?#]*@/gi, "$1")
    .replace(/(\S*\/[^\s?#]*)[?#]\S+/g, "$1…");
}

function list<T>(value: unknown): T[] {
  // Bozuk yanıt "bulgu yok" gibi görünmemeli.
  if (!Array.isArray(value)) throw new Error("Invalid evidence response");
  return value as T[];
}

function toFinding(module: ModuleName, raw: RawFinding, index: number): SharedFinding {
  const copy = module === "reputation" ? findingText.get(raw.code) : undefined;
  return {
    key: `${module}-${raw.id ?? index}`, module, code: raw.code,
    title: copy?.[0] ?? safeText(raw.title),
    rationale: copy?.[1] ?? (raw.rationale ? safeText(raw.rationale) : null),
    severity: raw.severity, anomaly: raw.is_anomaly === true, evidence: [],
  };
}

async function stored(module: "domain" | "infrastructure", id: string, signal: AbortSignal): Promise<ModuleEvidence> {
  const base = `/api/${module}/analyses/${encodeURIComponent(id)}`;
  const [rawFindings, rawEvidence] = await Promise.all([
    request<unknown>(base + "/findings", { signal }),
    request<{ items?: unknown } | null>(base + "/evidence", { signal }),
  ]);
  const rows = list<RawFinding>(rawFindings);
  const findings = rows.map((row, index) => toFinding(module, row, index));
  let unlinked = 0;
  for (const item of list<RawEvidence>(rawEvidence?.items)) {
    const index = rows.findIndex(row => item.finding_id ? row.id === item.finding_id : row.code === item.finding_code);
    if (index < 0) { unlinked += 1; continue; }
    findings[index].evidence.push({
      id: item.id, source: item.source ?? null, entity: safeText(item.entity),
      observedAt: item.observed_at, description: safeText(item.description),
    });
  }
  return { findings, detailed: true, sources: [], unlinked };
}

export async function loadModule(module: ModuleName, id: string, signal: AbortSignal): Promise<ModuleEvidence> {
  if (module === "domain" || module === "infrastructure") return stored(module, id, signal);
  const data = module === "behavior"
    ? await request<any>(`/api/behavior/analyses?${new URLSearchParams({ analysis_id: id })}`, { signal })
    : await request<any>(`/api/reputation/analyses/${encodeURIComponent(id)}`, { signal });
  if (data?.analysis_id !== id) throw new Error("Foreign evidence response");
  const rows = list<RawFinding>(module === "behavior" ? data.analysis?.findings : data.module_result?.findings);
  const findings = rows.map((row, index) => toFinding(module, row, index));
  if (module === "behavior" && data.references?.length) {
    let unlinked = 0;
    for (const ref of list<BehaviorReference>(data.references)) {
      const finding = findings.find(item => item.code === ref.code);
      if (!finding) { unlinked += 1; continue; }
      finding.key = "behavior-" + ref.finding_id;
      if (ref.evidence_id) finding.evidence.push({
        id: ref.evidence_id, source: "HTTP gözlemi", entity: safeText(data.target),
        observedAt: data.analysis.observed_at, description: safeText(ref.description),
      });
    }
    return { findings, detailed: true, sources: [], unlinked };
  }
  return {
    findings, detailed: false,
    sources: module === "reputation" ? list<string>(data.sources) : [], unlinked: 0,
  };
}
