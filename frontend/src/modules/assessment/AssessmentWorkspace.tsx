import { useCallback, useEffect, useRef, useState } from "react";
import type { AssessmentDetail, AssessmentModuleRun, AssessmentSummary } from "../../types/integration";
import { prepareTarget } from "../reputation/services/api";
import SharedEvidence from "../evidence";
import TrustExplanation, { isProvisional } from "../trust";
import { createAssessment, getAssessmentDetail, listAssessmentHistory } from "./services/api";
import "./assessment.css";

const labels: Record<string, string> = {
  domain: "Domain", infrastructure: "Infrastructure", behavior: "Behavior", reputation: "Reputation",
};
const statusLabels: Record<string, string> = {
  pending: "Sırada", running: "Çalışıyor", completed: "Tamamlandı", partial: "Kısmi sonuç",
  failed: "Başarısız", timed_out: "Zaman aşımı", skipped: "Atlandı",
  not_calculated: "Hesaplanmadı", not_assessable: "Değerlendirilemedi", calculated: "Hesaplandı",
  success: "Başarılı", unknown: "Bilinmiyor", sufficient: "Yeterli",
  insufficient: "Yetersiz", saved: "Kaydedildi", not_attempted: "Denemedi",
  conflict: "Çakışma", storage_failed: "Ortak kayıt başarısız",
};
const score = (value: number | null | undefined) =>
  value == null ? "Hesaplanamadı" : `${new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 2 }).format(value)} / 100`;
const date = (value?: string | null) => {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isFinite(parsed.getTime()) ? parsed.toLocaleString("tr-TR") : "—";
};

function ModuleRun({ item }: { item: AssessmentModuleRun }) {
  return (
    <article className="shared-module">
      <header>
        <div><span className="shared-eyebrow">MODÜL</span><h3>{labels[item.module] ?? item.module}</h3></div>
        <span className={`shared-status status-${item.execution_status}`}>
          {statusLabels[item.execution_status] ?? item.execution_status}
        </span>
      </header>
      <dl>
        <div><dt>Toplama</dt><dd>{statusLabels[item.collection_status ?? ""] ?? "—"}</dd></div>
        <div><dt>Veri kalitesi</dt><dd>{statusLabels[item.data_quality] ?? item.data_quality}</dd></div>
        <div><dt>Risk</dt><dd>{score(item.risk_score)}</dd></div>
        <div><dt>Confidence</dt><dd>{score(item.confidence_score)}</dd></div>
        <div><dt>Kayıt</dt><dd>{statusLabels[item.persistence_status] ?? item.persistence_status}</dd></div>
        <div><dt>Analiz kimliği</dt><dd className="shared-id">{item.analysis_id ?? "—"}</dd></div>
      </dl>
      {item.error_code && <p className="shared-module-error">Durum kodu: {item.error_code}</p>}
    </article>
  );
}

function HistoryItem({
  item, active, onSelect,
}: { item: AssessmentSummary; active: boolean; onSelect: () => void }) {
  return (
    <button type="button" className={"shared-history-item" + (active ? " is-active" : "")} onClick={onSelect}>
      <span className="shared-history-target">{item.display_target}</span>
      <span className="shared-history-meta">
        <span>{date(item.started_at)}</span>
        <span>{statusLabels[item.status] ?? item.status}</span>
      </span>
      <span className="shared-history-score">
        {isProvisional(item.trust) ? "Geçici trust" : "Trust"}: {item.trust.status === "calculated" ? score(item.trust.trust_score) : statusLabels[item.trust.status]}
      </span>
    </button>
  );
}

export default function AssessmentWorkspace({
  initialTarget = "", onExit,
}: { initialTarget?: string; onExit: () => void }) {
  const [target, setTarget] = useState(() => prepareTarget(initialTarget) ?? "");
  const [detail, setDetail] = useState<AssessmentDetail | null>(null);
  const [history, setHistory] = useState<AssessmentSummary[]>([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [busy, setBusy] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState("");
  const [idempotencyKey, setIdempotencyKey] = useState<string | null>(null);
  const active = useRef<AbortController | null>(null);

  const refreshHistory = useCallback(async () => {
    setHistoryLoading(true);
    try {
      const items = await listAssessmentHistory(20);
      setHistory(items);
      setHistoryError("");
    } catch {
      setHistoryError("Değerlendirme geçmişi yüklenemedi.");
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshHistory();
    return () => active.current?.abort();
  }, [refreshHistory]);

  async function submit() {
    if (active.current) return;
    const normalized = prepareTarget(target);
    if (!normalized) {
      setError("Herkese açık bir domain veya HTTP(S) adresi girin. Gizli parametreler kabul edilmez.");
      setDetail(null);
      return;
    }
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    setDetail(null);
    const key = idempotencyKey ?? crypto.randomUUID();
    setIdempotencyKey(key);
    setTarget(normalized);
    try {
      const result = await createAssessment(normalized, key, controller.signal);
      if (controller.signal.aborted) return;
      setDetail(result);
      setIdempotencyKey(null);
      await refreshHistory();
    } catch (cause) {
      if (controller.signal.aborted) return;
      const status = cause instanceof Error && "status" in cause ? Number(cause.status) : 0;
      if (status === 409) setError("Bu hedef için bir değerlendirme sürüyor veya idempotency anahtarı farklı bir hedefle kullanılmış.");
      else if (status === 429) setError("Analiz kapasitesi dolu. Biraz sonra yeniden deneyin.");
      else if (status === 401 || status === 403) setError("Değerlendirme için API erişim izni bulunamadı.");
      else if (status === 503) setError("Değerlendirme kaydedilemedi veya hizmet şu anda kullanılamıyor.");
      else setError("Değerlendirme başlatılamadı. Bağlantınızı kontrol edin.");
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function openHistory(item: AssessmentSummary) {
    setDetailLoading(true);
    setError("");
    try {
      setDetail(await getAssessmentDetail(item.assessment_id));
    } catch {
      setError("Seçilen değerlendirmenin ayrıntısı yüklenemedi.");
    } finally {
      setDetailLoading(false);
    }
  }

  const trust = detail?.trust;
  return (
    <section className="shared-assessment" aria-labelledby="shared-assessment-title">
      <header className="shared-assessment-header">
        <button type="button" className="shared-back" onClick={onExit}>← Dashboard</button>
        <div>
          <span className="shared-eyebrow">INTERNET TRUST INTELLIGENCE / UNIFIED ENGINE</span>
          <h1 id="shared-assessment-title">Ortak Güven Değerlendirmesi</h1>
          <p>Domain, Infrastructure, Behavior ve Reputation modüllerini tek değerlendirmede çalıştırın.</p>
        </div>
      </header>

      <form className="shared-assessment-form" onSubmit={event => { event.preventDefault(); void submit(); }}>
        <label htmlFor="shared-assessment-target">Domain veya HTTP(S) adresi</label>
        <div className="shared-assessment-input-row">
          <input id="shared-assessment-target" value={target} maxLength={2048}
            placeholder="example.com veya https://example.com" disabled={busy}
            autoComplete="off" spellCheck={false}
            onChange={event => { setTarget(event.target.value); setIdempotencyKey(null); setError(""); }} />
          <button type="submit" disabled={busy || !target.trim()}>
            {busy ? "Dört modül çalışıyor…" : "Dört modülü çalıştır"}
          </button>
        </div>
        <p>Analiz süresince hedefinize ait veriler modüller tarafından kendi kaynaklarıyla toplanır. Ham URL ayrıntıları geçmişe kaydedilmez. Ortak değerlendirme tekil IP hedefini kabul etmez. IP ve ASN kayıtları, bir alan adı analizinin Infrastructure sonuçlarındaki IP / ASN ağı bölümünde görüntülenir.</p>
      </form>

      {error && <p className="shared-error" role="alert">{error}</p>}
      {busy && <p className="shared-progress" role="status">Modüller paralel çalışıyor. Sonuçlar tamamlandığında ortak risk ve trust özeti gösterilecek.</p>}
      {detailLoading && <p className="shared-progress" role="status">Değerlendirme ayrıntısı yükleniyor…</p>}

      {detail && (
        <section className="shared-result" aria-label="Ortak değerlendirme sonucu">
          <header className="shared-result-header">
            <div>
              <span className="shared-eyebrow">DEĞERLENDİRİLEN HEDEF</span>
              <h2>{detail.display_target}</h2>
              <p>{date(detail.started_at)} · {statusLabels[detail.status] ?? detail.status}</p>
            </div>
            <span className={`shared-status status-${detail.status}`}>{statusLabels[detail.status] ?? detail.status}</span>
          </header>
          {detail.error_code === "storage_failed" && (
            <p className="shared-error" role="alert">
              Modül analizleri tamamlandı ve sonuçlar aşağıda görüntüleniyor. Ancak ortak değerlendirmenin geçmişe kaydedildiği doğrulanamadı; bu nedenle geçmişte görünmeyebilir. Bu ekrandan ayrılmadan önce sonucu not alın.
            </p>
          )}
          <div className="shared-trust-grid">
            <div><span>{trust && isProvisional(trust) ? "Trust score (geçici skor)" : "Trust score"}</span><strong>{score(trust?.trust_score)}</strong></div>
            <div><span>Risk score</span><strong>{score(trust?.risk_score)}</strong></div>
            <div><span>Confidence</span><strong>{score(trust?.confidence_score)}</strong></div>
            <div><span>Trust modeli</span><strong>{trust?.score_model_version ?? statusLabels[trust?.status ?? "not_calculated"]}</strong></div>
          </div>
          {trust?.status === "calculated" && <p className="shared-policy-note">
            Trust score = 100 − risk score. Modüllerin başlangıç ağırlıkları eşittir; eksik veya değerlendirilemeyen modüller sıfır risk olarak kabul edilmez. Model v{trust.score_model_version} henüz etiketli veriyle kalibre edilmemiştir.
          </p>}
          <TrustExplanation detail={detail} />
          <div className="shared-module-grid">
            {detail.modules.map(item => <ModuleRun key={item.module_run_id} item={item} />)}
          </div>
          <SharedEvidence detail={detail} />
        </section>
      )}

      <section className="shared-history" aria-labelledby="shared-history-title">
        <header>
          <div><span className="shared-eyebrow">SAVED ASSESSMENTS</span><h2 id="shared-history-title">Değerlendirme geçmişi</h2></div>
          <button type="button" onClick={() => void refreshHistory()} disabled={historyLoading}>Yenile</button>
        </header>
        {historyLoading && <p>Geçmiş yükleniyor…</p>}
        {historyError && <p className="shared-error" role="alert">{historyError}</p>}
        {!historyLoading && !historyError && history.length === 0 && <p>Henüz kaydedilmiş ortak değerlendirme yok.</p>}
        <div className="shared-history-list">
          {history.map(item => (
            <HistoryItem key={item.assessment_id} item={item}
              active={detail?.assessment_id === item.assessment_id}
              onSelect={() => void openHistory(item)} />
          ))}
        </div>
      </section>
    </section>
  );
}
