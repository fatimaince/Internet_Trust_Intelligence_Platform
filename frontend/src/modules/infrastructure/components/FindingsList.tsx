import { useMemo, useState } from "react";
import type { ChangeEvent } from "react";
import { severityLabel, SEVERITY_ORDER } from "../lib/format.ts";
import { countBySeverity, filterFindings } from "../lib/findings.ts";
import { explainFinding, plainCategoryLabel } from "../lib/explanations.ts";
import type { Category, FindingView, Severity } from "../types/api.ts";
import { SeverityBadge } from "./Badges.tsx";

const CATEGORIES: Category[] = ["indicator", "anomaly", "characteristic", "data_quality"];

export function FindingsList({ findings }: { findings: FindingView[] }) {
  const [severity, setSeverity] = useState<Severity | "">("");
  const [category, setCategory] = useState<Category | "">("");
  const [anomaliesOnly, setAnomalyesOnly] = useState(false);
  const [text, setText] = useState("");
  const shown = useMemo(
    () => filterFindings(findings, { severity, category, anomaliesOnly, text }),
    [findings, severity, category, anomaliesOnly, text],
  );
  const counts = countBySeverity(findings);

  return (
    <section aria-label="Explained findings">
      <p className="plain-intro">
        For each record, you can first read a plain-language explanation, then see why the result appeared and what you can do.
        Technical codes and raw explanations are available at the bottom.
      </p>

      <div className="counts friendly-counts" role="group" aria-label="Finding counts by severity">
        {[...SEVERITY_ORDER].reverse().map((level) => (
          <span key={level} className={"badge sev-" + level}>{severityLabel(level)}: {counts[level]}</span>
        ))}
      </div>

      <div className="filters friendly-filters">
        <div className="field">
          <label htmlFor="f-severity">Severity</label>
          <select id="f-severity" value={severity} onChange={(event: ChangeEvent<HTMLSelectElement>) => setSeverity(event.target.value as Severity | "")}>
            <option value="">All severities</option>
            {SEVERITY_ORDER.map((level) => <option key={level} value={level}>{severityLabel(level)}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-category">Finding type</label>
          <select id="f-category" value={category} onChange={(event: ChangeEvent<HTMLSelectElement>) => setCategory(event.target.value as Category | "")}>
            <option value="">All types</option>
            {CATEGORIES.map((item) => <option key={item} value={item}>{plainCategoryLabel(item)}</option>)}
          </select>
        </div>
        <div className="field search-field">
          <label htmlFor="f-text">Search findings</label>
          <input id="f-text" type="search" value={text} onChange={(event: ChangeEvent<HTMLInputElement>) => setText(event.target.value)} placeholder="Search explanation text" />
        </div>
        <label className="check" htmlFor="f-anom">
          <input id="f-anom" type="checkbox" checked={anomaliesOnly} onChange={(event: ChangeEvent<HTMLInputElement>) => setAnomalyesOnly(event.target.checked)} />
          Previous scanse göre değişenler
        </label>
      </div>

      <p className="muted" aria-live="polite">{shown.length} / {findings.length} records shown.</p>
      {shown.length === 0 && <p className="empty">No findings match these filters.</p>}

      <div className="friendly-finding-list">
        {shown.map((finding, index) => {
          const explanation = explainFinding(finding);
          return (
            <article className={"friendly-finding kind-" + explanation.kind} key={finding.id}>
              <div className="friendly-finding-top">
                <span className="finding-number">{String(index + 1).padStart(2, "0")}</span>
                <div className="finding-tags">
                  <SeverityBadge severity={finding.severity} />
                  <span className="tag">{plainCategoryLabel(finding.category)}</span>
                  {finding.is_anomaly && <span className="tag tag-anomaly">Change over time</span>}
                </div>
              </div>
              <h3>{explanation.heading}</h3>
              <p className="finding-meaning">{explanation.meaning}</p>

              <div className="finding-help-grid">
                <section>
                  <h4>Why am I seeing this result?</h4>
                  <p>{explanation.why}</p>
                </section>
                <section>
                  <h4>What should I do?</h4>
                  <p>{explanation.nextStep}</p>
                </section>
              </div>

              <p className={"finding-risk-note kind-" + explanation.kind}>{explanation.riskNote}</p>

              {finding.affected.length > 0 && (
                <p className="affected-values"><strong>Affected addresses:</strong> {finding.affected.map((value) => String(value)).join(", ")}</p>
              )}

              <details className="technical-details">
                <summary>Technical explanation and raw evidence</summary>
                <p>{finding.rationale}</p>
                <p><strong>Kontrol kodu:</strong> <code>{finding.code}</code></p>
                {finding.basis.length > 0 && (
                  <dl className="facts">
                    {finding.basis.map((item) => (
                      <div key={item.feature}><dt><code>{item.feature}</code></dt><dd>{String(item.value ?? "—")}</dd></div>
                    ))}
                  </dl>
                )}
              </details>
            </article>
          );
        })}
      </div>
    </section>
  );
}
