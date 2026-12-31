import type { Severity } from "./api";

export interface DomainEvidenceItem {
  source: string;
  entity: string;
  observed_at: string;
  description: string;
  severity: Severity;
  raw?: Record<string, unknown>;
}

export interface DomainFinding {
  code: string;
  title: string;
  rationale: string;
  severity: Severity;
  is_anomaly: boolean;
  evidence: DomainEvidenceItem[];
}

export interface DomainModuleResult {
  module: "domain";
  entity: string;
  risk_score: number | null;
  confidence_score: number | null;
  findings: DomainFinding[];
  analyzed_at: string;
}
