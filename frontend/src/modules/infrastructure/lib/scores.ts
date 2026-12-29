import type { AnalysisStatus, ConfidenceView, RiskView } from "../types/api.ts";
import { formatScore, levelLabel } from "./format.ts";

export interface ScoreDescription {
  title: string;
  value: string; // büyük gösterim
  label: string; // metin etiketi (renk tek başına anlam taşımaz)
  tone: string; // CSS sınıfı için
  percent: number | null; // ölçer dolumu; null = ölçer yok
  detail: string;
}

export const isFinished = (status: AnalysisStatus | string): boolean => status === "completed" || status === "failed";

export function describeRisk(risk: RiskView, status: AnalysisStatus | string): ScoreDescription {
  const title = "Risk Skoru";
  if (!isFinished(status)) {
    return { title, value: "…", label: "Hesaplanıyor", tone: "pending", percent: null, detail: "Analiz tamamlanınca gösterilir." };
  }
  if (risk.score === null || risk.score === undefined) {
    return {
      title, value: "—", label: "Değerlendirilemedi", tone: "neutral", percent: null,
      detail: "Analiz edilecek altyapı gözlemi yok (ör. alan adı çözülemedi). Skorun olmaması “güvenli” anlamına gelmez.",
    };
  }
  const partial = risk.assessment_status === "partial";
  return {
    title, value: `${formatScore(risk.score)}/100`,
    label: `${levelLabel(risk.level)} risk`, tone: risk.level ?? "neutral", percent: Math.max(0, Math.min(100, risk.score)),
    detail: partial
      ? "Kısmi değerlendirme: ASN verisi alınamadı; skor yalnızca eldeki kanıtlara dayanır. Eksik veri riski artırmaz, yalnızca güveni düşürür."
      : "İncelenen altyapının risk düzeyi. Eksik veri riski artırmaz; tek bir altyapı sinyali yüksek risk anlamına gelmez.",
  };
}

export function describeConfidence(conf: ConfidenceView, status: AnalysisStatus | string): ScoreDescription {
  const title = "Güven Skoru";
  if (!isFinished(status)) {
    return { title, value: "…", label: "Hesaplanıyor", tone: "pending", percent: null, detail: "Analiz tamamlanınca gösterilir." };
  }
  if (conf.score === null || conf.score === undefined) {
    return { title, value: "—", label: "Hesaplanamadı", tone: "neutral", percent: null, detail: "Güven skoru üretilemedi." };
  }
  return {
    title, value: `${formatScore(conf.score)}/100`, label: `${levelLabel(conf.level)} güven`,
    tone: `conf-${conf.level ?? "neutral"}`, percent: Math.max(0, Math.min(100, conf.score)),
    detail: "Sonucun ne kadar güvenilir olduğunu gösterir (veri toplama ve veri kalitesi). Riskten bağımsızdır: yüksek güven düşük risk demek değildir.",
  };
}
