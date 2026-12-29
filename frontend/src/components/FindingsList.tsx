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
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);
  const [text, setText] = useState("");
  const shown = useMemo(
    () => filterFindings(findings, { severity, category, anomaliesOnly, text }),
    [findings, severity, category, anomaliesOnly, text],
  );
  const counts = countBySeverity(findings);

  return (
    <section aria-label="Açıklamalı bulgular">
      <p className="plain-intro">
        Her kayıt için önce günlük dille açıklamayı, ardından neden bu sonucun çıktığını ve ne yapabileceğinizi görebilirsiniz.
        Teknik kodlar ve ham açıklamalar en altta isteğe bağlıdır.
      </p>

      <div className="counts friendly-counts" role="group" aria-label="Önem derecesine göre bulgu sayıları">
        {[...SEVERITY_ORDER].reverse().map((level) => (
          <span key={level} className={"badge sev-" + level}>{severityLabel(level)}: {counts[level]}</span>
        ))}
      </div>

      <div className="filters friendly-filters">
        <div className="field">
          <label htmlFor="f-severity">Önem derecesi</label>
          <select id="f-severity" value={severity} onChange={(event: ChangeEvent<HTMLSelectElement>) => setSeverity(event.target.value as Severity | "")}>
            <option value="">Tüm dereceler</option>
            {SEVERITY_ORDER.map((level) => <option key={level} value={level}>{severityLabel(level)}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-category">Bulgu türü</label>
          <select id="f-category" value={category} onChange={(event: ChangeEvent<HTMLSelectElement>) => setCategory(event.target.value as Category | "")}>
            <option value="">Tüm türler</option>
            {CATEGORIES.map((item) => <option key={item} value={item}>{plainCategoryLabel(item)}</option>)}
          </select>
        </div>
        <div className="field search-field">
          <label htmlFor="f-text">Bulgu ara</label>
          <input id="f-text" type="search" value={text} onChange={(event: ChangeEvent<HTMLInputElement>) => setText(event.target.value)} placeholder="Açıklamada kelime ara" />
        </div>
        <label className="check" htmlFor="f-anom">
          <input id="f-anom" type="checkbox" checked={anomaliesOnly} onChange={(event: ChangeEvent<HTMLInputElement>) => setAnomaliesOnly(event.target.checked)} />
          Önceki analizlere göre değişenler
        </label>
      </div>

      <p className="muted" aria-live="polite">{shown.length} / {findings.length} kayıt gösteriliyor.</p>
      {shown.length === 0 && <p className="empty">Bu seçimlerle eşleşen bulgu yok.</p>}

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
                  {finding.is_anomaly && <span className="tag tag-anomaly">Zaman içindeki değişim</span>}
                </div>
              </div>
              <h3>{explanation.heading}</h3>
              <p className="finding-meaning">{explanation.meaning}</p>

              <div className="finding-help-grid">
                <section>
                  <h4>Neden bu sonucu gördüm?</h4>
                  <p>{explanation.why}</p>
                </section>
                <section>
                  <h4>Ne yapmalıyım?</h4>
                  <p>{explanation.nextStep}</p>
                </section>
              </div>

              <p className={"finding-risk-note kind-" + explanation.kind}>{explanation.riskNote}</p>

              {finding.affected.length > 0 && (
                <p className="affected-values"><strong>İlgili adresler:</strong> {finding.affected.map((value) => String(value)).join(", ")}</p>
              )}

              <details className="technical-details">
                <summary>Teknik açıklama ve ham dayanak</summary>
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
