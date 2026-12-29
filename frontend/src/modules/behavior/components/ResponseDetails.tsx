import type { BehaviorAnalyzeResponse } from "../types/api";
import { safeAddress } from "../lib/format";

export function ResponseDetails({ result }: { result: BehaviorAnalyzeResponse }) {
  const data = result.normalized_data;
  return (
    <div className={data.redirect_chain.length ? "behavior-detail-grid" : ""}>
      <section className="behavior-panel">
        <div className="behavior-overline">HTTP YANITI</div><h3>Yanıt bilgileri</h3>
        <dl className="behavior-definition-list">
          <dt>Content-Type</dt><dd>{data.content_type?.canonical ?? "Alınamadı"}</dd>
          <dt>Sayfa başlığı</dt><dd>{data.status_code == null ? "—" : data.page_title || "Bulunamadı"}</dd>
        </dl>
        <details className="behavior-technical">
          <summary>Teknik ayrıntılar</summary>
          <dl className="behavior-definition-list">
            <dt>Kural sürümü</dt><dd>{result.analysis.rules_version}</dd>
            <dt>İncelenen kural</dt><dd>{result.analysis.rules_evaluated.length}</dd>
            {result.analysis_id && <><dt>Analiz kimliği</dt><dd className="behavior-id">{result.analysis_id}</dd></>}
            <dt>Collection ID</dt><dd className="behavior-id">{result.collection_id}</dd>
            <dt>Assessment ID</dt><dd className="behavior-id">{result.assessment_id}</dd>
          </dl>
        </details>
      </section>
      {data.redirect_chain.length > 0 && (
        <section className="behavior-panel">
          <div className="behavior-overline">BAĞLANTI AKIŞI</div><h3>Yönlendirme zinciri</h3>
          <ol className="behavior-redirect-list">
            {data.redirect_chain.map((item, index) => (
              <li key={`${item.from}-${index}`}><span>{item.status_code}</span><div><strong>{safeAddress(item.from)}</strong><small>→ {safeAddress(item.to)}</small></div></li>
            ))}
          </ol>
        </section>
      )}
    </div>
  );
}
