import type { BehaviorReport } from "../types/api";
import { safeAddress } from "../lib/format";

export function ResponseDetails({ result }: { result: BehaviorReport }) {
  const data = result.snapshot ? null : result.normalized_data;
  const redirects = data?.redirect_chain ?? [];
  return (
    <div className={redirects.length ? "behavior-detail-grid" : ""}>
      <section className="behavior-panel">
        <div className="behavior-overline">HTTP RESPONSE</div><h3>Response details</h3>
        {data ? <dl className="behavior-definition-list">
          <dt>Content-Type</dt><dd>{data.content_type?.canonical ?? "Unavailable"}</dd>
          <dt>Page title</dt><dd>{data.status_code == null ? "—" : data.page_title || (result.collection_status === "partial" ? "Undetermined" : "Not found")}</dd>
        </dl> : (
          <p className="behavior-muted">Showing the saved summary. Raw headers, page title, and redirect URLs are not stored.</p>
        )}
        <details className="behavior-technical">
          <summary>Technical details</summary>
          <dl className="behavior-definition-list">
            {result.snapshot && <><dt>Score model</dt><dd>{result.score_model_version ?? "Not in record"}</dd></>}
            <dt>Rule version</dt><dd>{result.analysis.rules_version}</dd>
            <dt>Rules evaluated</dt><dd>{result.analysis.rules_evaluated.length}</dd>
            {result.analysis_id && <><dt>Analysis ID</dt><dd className="behavior-id">{result.analysis_id}</dd></>}
            <dt>Collection ID</dt><dd className="behavior-id">{result.collection_id}</dd>
            <dt>Assessment ID</dt><dd className="behavior-id">{result.assessment_id}</dd>
          </dl>
        </details>
      </section>
      {redirects.length > 0 && (
        <section className="behavior-panel">
          <div className="behavior-overline">CONNECTION FLOW</div><h3>Redirect chain</h3>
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
