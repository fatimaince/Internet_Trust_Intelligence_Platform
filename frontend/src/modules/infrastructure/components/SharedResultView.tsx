import { formatDateTime, formatScore, sourceLabel } from "../lib/format.ts";
import type { ModuleResult } from "../types/integration.ts";
import { SeverityBadge } from "./Badges.tsx";

/** Module-independent view for the unified results screen; based only on the `ModuleResult` contract. */
export function SharedResultView({ result }: { result: ModuleResult }) {
  return (
    <section aria-label="Unified system view">
      <p className="muted">
        This view displays the <code>ModuleResult</code> contract consumed by the shared Trust Engine. Risk and confidence scores are separate fields and must not be combined.
      </p>
      <dl className="facts">
        <div><dt>Module</dt><dd>{result.module}</dd></div>
        <div><dt>Entity</dt><dd>{result.entity}</dd></div>
        <div><dt>Risk score</dt><dd>{result.risk_score === null ? "Not assessed" : `${formatScore(result.risk_score)}/100`}</dd></div>
        <div><dt>Confidence score</dt><dd>{result.confidence_score === null ? "Not calculated" : `${formatScore(result.confidence_score)}/100`}</dd></div>
        <div><dt>Analysis time</dt><dd>{formatDateTime(result.analyzed_at)}</dd></div>
      </dl>
      <ul className="cards">
        {result.findings.map((f) => (
          <li key={f.code}>
            <article className={`card finding sev-${f.severity}`}>
              <header><SeverityBadge severity={f.severity} /><code className="code">{f.code}</code>{f.is_anomaly && <span className="tag tag-anomaly">Anomaly</span>}</header>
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
