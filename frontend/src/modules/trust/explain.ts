import type { AssessmentDetail, AssessmentModuleRun, TrustSummary } from "../../types/integration";

export type ModuleName = AssessmentModuleRun["module"];
export interface Contribution { module: ModuleName; risk: number; points: number }
export interface Blocker { module: ModuleName; reason: string }
export interface TrustExplanationData {
  /** null: katkılar doğrulanamadı veya ortak puan yok. */
  contributions: Contribution[] | null;
  /** Ortak puanı engelleyen veya geçici kılan modüller. */
  blockers: Blocker[];
  provisional: boolean;
}

const MODULES: ModuleName[] = ["domain", "infrastructure", "behavior", "reputation"];

// backend/app/services/trust_engine.py ile aynı politika. Bilinmeyen sürüm için tahmin yapılmaz.
const EQUAL: Record<ModuleName, number> = { domain: 0.25, infrastructure: 0.25, behavior: 0.25, reputation: 0.25 };
const PROVISIONAL = "1.1.0-provisional";
const WEIGHTS = new Map([["1.0.0", EQUAL], ["1.1.0", EQUAL], [PROVISIONAL, EQUAL]]);

export const isProvisional = (trust: TrustSummary) =>
  trust.status === "calculated" && trust.score_model_version === PROVISIONAL;

const round = (value: number) => Math.round(value * 100) / 100;

function contributions({ trust, modules }: AssessmentDetail): Contribution[] | null {
  const weights = WEIGHTS.get(trust.score_model_version ?? "");
  if (trust.status !== "calculated" || trust.risk_score === null || !weights) return null;
  const used: { module: ModuleName; risk: number }[] = [];
  for (const module of MODULES) {
    const runs = modules.filter(item => item.module === module);
    if (runs.length !== 1) return null;
    const risk = runs[0].risk_score;
    if (risk !== null) used.push({ module, risk });
    else if (!isProvisional(trust)) return null;
  }
  // Geçici skorda ağırlıklar yalnızca riski olan modüllere dağıtılır.
  const totalWeight = used.reduce((sum, row) => sum + weights[row.module], 0);
  if (!totalWeight) return null;
  const rows = used.map(row => ({ ...row, points: round(row.risk * weights[row.module] / totalWeight) }));
  // Toplam tutmuyorsa yanlış bir açıklama göstermek yerine payları gizle.
  const total = used.reduce((sum, row) => sum + row.risk * weights[row.module], 0) / totalWeight;
  if (Math.abs(total - trust.risk_score) > 0.01) return null;
  return rows.sort((a, b) => b.points - a.points);
}

function blockReason(run: AssessmentModuleRun): string | null {
  const status = run.execution_status;
  if (status === "pending" || status === "running") return "Analiz henüz tamamlanmadı.";
  if (status === "timed_out" || run.error_code === "timeout") return "Analiz zamanında tamamlanmadı.";
  if (status === "skipped") return "Modül şu anda çalıştırılamadı.";
  if (run.error_code === "invalid_target" || run.error_code === "unsupported_target") {
    return "Bu hedef modül tarafından desteklenmiyor.";
  }
  if (run.collection_status === "failed") return "Gerekli veri toplanamadı.";
  if (status === "failed") return "Analiz sırasında bir hata oluştu.";
  if (status === "partial" || run.collection_status === "partial" || run.data_quality === "partial") {
    return "Verinin bir kısmı toplanamadı.";
  }
  if (run.risk_score === null) return "Risk puanı için yeterli kanıt bulunamadı.";
  if (run.collection_status !== "success" || run.data_quality !== "sufficient") {
    return "Verinin yeterli olduğu doğrulanamadı.";
  }
  return null;
}

export function explainTrust(detail: AssessmentDetail): TrustExplanationData {
  const provisional = isProvisional(detail.trust);
  if (detail.trust.status === "calculated" && !provisional) {
    return { contributions: contributions(detail), blockers: [], provisional };
  }
  const blockers: Blocker[] = [];
  for (const module of MODULES) {
    const run = detail.modules.find(item => item.module === module);
    const reason = run ? blockReason(run) : "Bu değerlendirmede modülün sonucu yok.";
    if (reason) blockers.push({ module, reason });
  }
  return { contributions: contributions(detail), blockers, provisional };
}
