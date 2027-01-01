import type { BehaviorReport } from "../types/api";
import { safeAddress } from "../lib/format";

export function ResponseDetails({ result }: { result: BehaviorReport }) {
  const data = result.snapshot ? null : result.normalized_data;
  const redirects = data?.redirect_chain ?? [];
  return (
    <div className={redirects.length ? "behavior-detail-grid" : ""}>
      <section className="behavior-panel">
        <div className="behavior-overline">HTTP YANITI</div><h3>Yanıt bilgileri</h3>
        {data ? <dl className="behavior-definition-list">
          <dt>Content-Type</dt><dd>{data.content_type?.canonical ?? "Alınamadı"}</dd>
          <dt>Sayfa başlığı</dt><dd>{data.status_code == null ? "—" : data.page_title || (result.collection_status === "partial" ? "Belirlenemedi" : "Bulunamadı")}</dd>
        </dl> : (
          <p className="behavior-muted">Kayıtlı özet gösteriliyor. Ham başlıklar, sayfa başlığı ve yönlendirme adresleri saklanmaz.</p>
        )}
        <details className="behavior-technical">
          <summary>Teknik ayrıntılar</summary>
          <dl className="behavior-definition-list">
            {result.snapshot && <><dt>Puan modeli</dt><dd>{result.score_model_version ?? "Kayıtta yok"}</dd></>}
            <dt>Kural sürümü</dt><dd>{result.analysis.rules_version}</dd>
            <dt>İncelenen kural</dt><dd>{result.analysis.rules_evaluated.length}</dd>
            {result.analysis_id && <><dt>Analiz kimliği</dt><dd className="behavior-id">{result.analysis_id}</dd></>}
            <dt>Collection ID</dt><dd className="behavior-id">{result.collection_id}</dd>
            <dt>Assessment ID</dt><dd className="behavior-id">{result.assessment_id}</dd>
          </dl>
        </details>
      </section>
      {redirects.length > 0 && (
        <section className="behavior-panel">
          <div className="behavior-overline">BAĞLANTI AKIŞI</div><h3>Yönlendirme zinciri</h3>
          <ol className="behavior-redirect-list">
            {redirects.map((item, index) => (
              <li key={`${item.from}-${index}`}><span>{item.status_code}</span><div><strong>{safeAddress(item.from)}</strong><small>→ {safeAddress(item.to)}</small></div></li>
            ))}
          </ol>
        </section>
      )}
    </div>
  );
}
