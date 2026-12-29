import { formatDateTime, formatScore, sourceLabel } from "../lib/format.ts";
import type { ModuleResult } from "../types/integration.ts";
import { SeverityBadge } from "./Badges.tsx";

/** Ortak sonuç ekranı için modülden bağımsız görünüm: yalnızca `ModuleResult` sözleşmesine dayanır. */
export function SharedResultView({ result }: { result: ModuleResult }) {
  return (
    <section aria-label="Ortak sistem görünümü">
      <p className="muted">
        Bu görünüm, ortak Trust Engine'in tüketeceği <code>ModuleResult</code> sözleşmesini gösterir. Risk ve Güven skorları ayrı alanlardır ve birleştirilmemelidir.
      </p>
      <dl className="facts">
        <div><dt>Modül</dt><dd>{result.module}</dd></div>
        <div><dt>Varlık</dt><dd>{result.entity}</dd></div>
        <div><dt>Risk skoru</dt><dd>{result.risk_score === null ? "değerlendirilemedi" : `${formatScore(result.risk_score)}/100`}</dd></div>
        <div><dt>Güven skoru</dt><dd>{result.confidence_score === null ? "hesaplanamadı" : `${formatScore(result.confidence_score)}/100`}</dd></div>
        <div><dt>Analiz zamanı</dt><dd>{formatDateTime(result.analyzed_at)}</dd></div>
      </dl>
      <ul className="cards">
        {result.findings.map((f) => (
          <li key={f.code}>
            <article className={`card finding sev-${f.severity}`}>
              <header><SeverityBadge severity={f.severity} /><code className="code">{f.code}</code>{f.is_anomaly && <span className="tag tag-anomaly">Anomali</span>}</header>
              <h4>{f.title}</h4>
              <p>{f.rationale}</p>
              <ul className="plain">
                {f.evidence.map((e, i) => (
                  <li key={`${e.source}-${e.entity}-${i}`}><span className="tag">{sourceLabel(e.source)}</span> <code>{e.entity}</code> — {e.description}</li>
                ))}
              </ul>
            </article>
          </li>
        ))}
      </ul>
    </section>
  );
}
