import type { AnalysisStatus, ConfidenceView, RiskView } from "../types/api.ts";
import { formatScore, levelLabel } from "./format.ts";

export interface ScoreDescription {
  title: string;
  value: string; // large display value
  label: string; // text label (color alone does not convey meaning)
  tone: string; // used for the CSS class
  percent: number | null; // meter fill; null = no meter
  detail: string;
}

export const isFinished = (status: AnalysisStatus | string): boolean => status === "completed" || status === "failed";

export function describeRisk(risk: RiskView, status: AnalysisStatus | string): ScoreDescription {
  const title = "Risk Score";
  if (!isFinished(status)) {
    return { title, value: "…", label: "Calculating", tone: "pending", percent: null, detail: "Displayed when the analysis is complete." };
  }
  if (risk.score === null || risk.score === undefined) {
    return {
      title, value: "—", label: "Not assessable", tone: "neutral", percent: null,
      detail: "No infrastructure observation was available for assessment (for example, the domain could not be resolved). The absence of a score does not mean the site is safe.",
    };
  }
  const partial = risk.assessment_status === "partial";
  return {
    title, value: `${formatScore(risk.score)}/100`,
    label: `${levelLabel(risk.level)} risk`, tone: risk.level ?? "neutral", percent: Math.max(0, Math.min(100, risk.score)),
    detail: partial
      ? "Partial assessment: ASN data was unavailable, so the score is based only on the available evidence. Missing data does not increase risk; it only reduces confidence."
      : "Risk level of the inspected infrastructure. Missing data does not increase risk; a single infrastructure signal does not imply high risk.",
  };
}

export function describeConfidence(conf: ConfidenceView, status: AnalysisStatus | string): ScoreDescription {
  const title = "Confidence Score";
  if (!isFinished(status)) {
    return { title, value: "…", label: "Calculating", tone: "pending", percent: null, detail: "Displayed when the analysis is complete." };
  }
  if (conf.score === null || conf.score === undefined) {
    return { title, value: "—", label: "Not calculated", tone: "neutral", percent: null, detail: "A confidence score could not be produced." };
  }
  return {
    title, value: `${formatScore(conf.score)}/100`, label: `${levelLabel(conf.level)} confidence`,
    tone: `conf-${conf.level ?? "neutral"}`, percent: Math.max(0, Math.min(100, conf.score)),
    detail: "Describes how reliable the result is based on data collection and data quality. It is independent of risk: high confidence does not mean low risk.",
  };
}
