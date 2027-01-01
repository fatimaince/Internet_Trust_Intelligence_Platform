import { useState } from "react";
import { analyzeBehavior, getSavedBehavior } from "./services/api";
import type { BehaviorLookup, BehaviorReport } from "./types/api";
import { formatDate, safeAddress } from "./lib/format";
import { FindingsList } from "./components/FindingsList";
import { HttpMetrics } from "./components/HttpMetrics";
import { ResponseDetails } from "./components/ResponseDetails";
import { RiskSummary } from "./components/RiskSummary";
import "./styles/behavior.css";

const collectionLabels: Record<string, string> = {
  success: "Toplama tamamlandı",
  partial: "Kısmi toplama",
  failed: "HTTP yanıtı alınamadı",
};

function collectionNote(result: BehaviorReport) {
  const status = result.normalized_data.status_code;
  if (result.collection_error === "tls_certificate_invalid")
    return "TLS sertifikası doğrulanamadı. Sertifika kontrolü atlanmadı ve HTTP’ye geçilmedi.";
  if (result.collection_error === "collection_timeout")
    return "HTTP toplama süresi doldu. Eksik gözlem için risk puanı hesaplanmadı.";
  if (result.collection_error === "body_limit")
    return "Yanıt gövdesi 1 MB sınırını aştı. Başlıklar gösteriliyor, kısmi sonuç için risk puanı hesaplanmadı.";
  if (status === 403 || status === 503)
    return `HTTP ${status} · ${status === 403 ? "Erişim reddedildi" : "Hizmet geçici olarak kullanılamıyor"}. Değerlendirme yalnızca bu hata yanıtını kapsar.`;
  if (!result.snapshot && result.collection_error)
    return "Hedefin herkese açık bir web adresi olduğunu kontrol edin. Eksik ölçümler değerlendirmeye alınmadı.";
  return null;
}

export default function BehaviorWorkspace({ initialTarget = "", initialAssessmentId }: { initialTarget?: string; initialAssessmentId?: string }) {
  const [target, setTarget] = useState(initialTarget);
  const [result, setResult] = useState<BehaviorReport | null>(null);
  const [loading, setLoading] = useState<"analysis" | "saved" | null>(null);
  const busy = loading !== null;
  const note = result && collectionNote(result);
  const [lookup, setLookup] = useState<BehaviorLookup>(initialAssessmentId ? "assessment_id" : "analysis_id");
  const [recordId, setRecordId] = useState(initialAssessmentId || "");
  const [readError, setReadError] = useState("");
  const [error, setError] = useState("");
  const [retryable, setRetryable] = useState(false);

  const openSaved = async () => {
    if (busy || !recordId.trim()) return;
    setError("");
    setRetryable(false);
    setReadError("");
    setResult(null);
    setLoading("saved");
    try {
      setResult(await getSavedBehavior(lookup, recordId.trim()));
    } catch (reason) {
      const status = reason instanceof Error && "status" in reason ? Number(reason.status) : 0;
      setReadError(status === 404 ? "Bu kimliğe ait Behavior kaydı bulunamadı."
        : status === 422 ? "Geçerli bir UUID girin."
        : status === 401 || status === 403 ? "Kayıt için erişim izninizi kontrol edin."
        : "Kayıt şu anda açılamıyor. Lütfen tekrar deneyin.");
    } finally {
      setLoading(null);
    }
  };

  const submit = async () => {
    setReadError("");
    setRetryable(false);
    const value = target.trim();
    if (!value || busy) return;

    try {
      const url = new URL(value.includes("://") ? value : "https://" + value);
      if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.port) {
        throw new Error();
      }
    } catch {
      setResult(null);
      setError("Bir alan adı veya standart portta, kullanıcı bilgisi içermeyen HTTP(S) adresi girin.");
      return;
    }
    setLoading("analysis");
    setError("");
    setResult(null);
    try {
      setResult(await analyzeBehavior(value));
    } catch (reason) {
      const status = reason instanceof Error && "status" in reason ? Number(reason.status) : 0;
      if (status === 401 || status === 403) {
        setError("Bu işlem için erişim izninizi kontrol edin.");
      } else if (status === 400 || status === 422) {
        setError("Alan adını veya web adresini kontrol edip yeniden gönderin.");
      } else {
        setRetryable(true);
        setError("Şu anda sonuç alınamıyor. Biraz sonra yeniden deneyebilirsiniz.");
      }
    } finally {
      setLoading(null);
    }
  };

  return (
    <section className="behavior-workspace" aria-labelledby="behavior-heading">
      <div className="behavior-workspace-kicker"><span /> WEB SIGNALS / MODULE 03</div>
      <div className="behavior-workspace-heading">
        <div>
          <h1 id="behavior-heading">Behavior <span>Analysis</span></h1>
          <p>HTTP yanıtlarını, yönlendirmeleri ve tarayıcı güvenlik başlıklarını açıklanabilir teknik bulgularla inceleyin.</p>
        </div>
        <div className="behavior-module-mark" aria-hidden="true">HTTP<span>03</span></div>
      </div>

      <form className="behavior-search" onSubmit={event => { event.preventDefault(); void submit(); }}>
        <label htmlFor="behavior-target">
          <small>ANALİZ EDİLECEK URL VEYA DOMAIN</small>
          <input
            id="behavior-target"
            maxLength={2048}
            disabled={busy}
            value={target}
            onChange={event => { setTarget(event.target.value); setError(""); }}
            placeholder="https://example.com"
            aria-label="Analiz edilecek URL veya domain"
            autoComplete="url"
            spellCheck={false}
          />
        </label>
        <button type="submit" disabled={busy || !target.trim()}>
          {loading === "analysis" ? <><span className="behavior-button-spinner" /> Analiz ediliyor</> : <>HTTP davranışını analiz et <span>↗</span></>}
        </button>
      </form>
      <p className="behavior-search-hint">Yalnızca HTTP(S) ve genel internete açık hedefler desteklenir. Yerel ağ ve özel IP hedefleri güvenlik amacıyla reddedilir.</p>

      <details className="behavior-technical behavior-history">
        <summary>Kayıtlı raporu aç</summary>
        <p className="behavior-search-hint">Teknik ayrıntılardaki kimliği girin. Değerlendirme kimliği en son kaydı açar. Yeni analiz yapılmaz.</p>
        <form className="behavior-search" onSubmit={event => { event.preventDefault(); void openSaved(); }}>
          <label>
            <select aria-label="Kimlik türü" disabled={busy} value={lookup}
              onChange={event => { setLookup(event.target.value as BehaviorLookup); setReadError(""); }}>
              <option value="analysis_id">Analiz kimliği</option>
              <option value="assessment_id">Değerlendirme kimliği (Assessment ID)</option>
            </select>
            <input aria-label="Kayıt kimliği" value={recordId} placeholder="UUID" autoComplete="off"
              disabled={busy} maxLength={36} spellCheck={false}
              onChange={event => { setRecordId(event.target.value); setReadError(""); }} />
          </label>
          <button type="submit" disabled={busy || !recordId.trim()}>
            {loading === "saved" ? "Kayıt açılıyor…" : "Raporu aç"}
          </button>
        </form>
        {readError && <div className="behavior-inline-error" role="alert">{readError}</div>}
      </details>

      {loading === "analysis" && <div className="behavior-inline-state" role="status"><span className="behavior-loading-orbit" /> Güvenli HTTP toplama ve analiz sürüyor…</div>}
      {error && (
        <div className="behavior-inline-error" role="alert">
          <strong>Analiz tamamlanamadı</strong>
          <span>{error}</span>
          {retryable && <button type="button" onClick={submit}>Tekrar dene</button>}
        </div>
      )}

      {!result && !busy && !error && !readError && (
        <div className="behavior-empty-state">
          <div className="behavior-empty-icon">↗</div>
          <div><strong>Web davranışı analizini başlatın</strong><p>Bir URL veya domain girin. HTTP durumu, HTTPS, HSTS, CSP, yanıt süresi ve yönlendirme zinciri değerlendirilsin.</p></div>
        </div>
      )}

      {result && (
        <div className="behavior-report" aria-live="polite">
          <div className="behavior-report-header">
            <div><div className="behavior-overline">{result.snapshot ? "KAYITLI DAVRANIŞ RAPORU" : "DAVRANIŞ RAPORU"}</div><h2>{safeAddress(result.target)}</h2><p>Gözlem: {formatDate(result.analysis.observed_at)} <span>·</span> Analiz: {formatDate(result.analysis.analyzed_at)}</p></div>
            <span className={`behavior-collection-status ${result.collection_status}`}>{collectionLabels[result.collection_status]}</span>
          </div>

          <RiskSummary result={result} />
          {note && <div className="behavior-collection-note">{note}</div>}
          <HttpMetrics result={result} />
          <ResponseDetails result={result} />
          <FindingsList result={result} />
        </div>
      )}

      <div className="behavior-disclaimer">
        <strong>Kapsam</strong> HTTP riski yalnızca bu gözlemi kapsar. Düşük puan sitenin güvenli olduğunu garanti etmez.
      </div>
    </section>
  );
}
