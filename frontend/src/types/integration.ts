// backend/app/schemas/integration.py ile birebir uyumlu tutulmalıdır (taslak).
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface EvidenceItem {
  source: string;
  entity: string;
  observed_at: string;
  description: string;
  severity: Severity;
  raw?: Record<string, unknown> | null;
}

export interface Finding {
  code: string;
  title: string;
  rationale: string;
  severity: Severity;
  is_anomaly: boolean;
  evidence: EvidenceItem[];
}

export interface ModuleResult {
  module: "domain" | "infrastructure" | "behavior" | "reputation";
  entity: string;
  risk_score: number | null;
  confidence_score: number | null;
  findings: Finding[];
  analyzed_at: string;
}
