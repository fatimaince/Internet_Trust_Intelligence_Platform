import { useMemo, useState } from "react";
import type { ChangeEvent } from "react";
import { categoryLabel, severityLabel, SEVERITY_ORDER } from "../lib/format.ts";
import { countBySeverity, describeValue, filterFindings } from "../lib/findings.ts";
import type { Category, FindingView, Severity } from "../types/api.ts";
import { SeverityBadge } from "./Badges.tsx";

const CATEGORIES: Category[] = ["indicator", "anomaly", "characteristic", "data_quality"];

export function FindingsList({ findings }: { findings: FindingView[] }) {
  const [severity, setSeverity] = useState<Severity | "">("");
  const [category, setCategory] = useState<Category | "">("");
  const [anomaliesOnly, setAnomaliesOnly] = useState(false);
  const [text, setText] = useState("");
  const shown = useMemo(() => filterFindings(findings, { severity, category, anomaliesOnly, text }), [findings, severity, category, anomaliesOnly, text]);
  const counts = countBySeverity(findings);

  return (
    <section aria-label="Bulgular">
      <p className="muted">
        Bulgular tek başına kötü niyet kanıtı değildir; her biri gerekçesi ve kanıtıyla birlikte, bağlamı içinde değerlendirilmelidir.
      </p>
      <div className="counts" role="group" aria-label="Önem düzeyine göre sayılar">
        {[...SEVERITY_ORDER].reverse().map((s) => (
          <span key={s} className={`badge sev-${s}`}>{severityLabel(s)}: {counts[s]}</span>
        ))}
      </div>

      <div className="filters">
        <div className="field">
          <label htmlFor="f-severity">Önem</label>
          <select id="f-severity" value={severity} onChange={(e: ChangeEvent<HTMLSelectElement>) => setSeverity(e.target.value as Severity | "")}>
            <option value="">Tümü</option>
            {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{severityLabel(s)}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-category">Kategori</label>
          <select id="f-category" value={category} onChange={(e: ChangeEvent<HTMLSelectElement>) => setCategory(e.target.value as Category | "")}>
            <option value="">Tümü</option>
            {CATEGORIES.map((c) => <option key={c} value={c}>{categoryLabel(c)}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-text">Ara</label>
          <input id="f-text" type="search" value={text} onChange={(e: ChangeEvent<HTMLInputElement>) => setText(e.target.value)} placeholder="başlık veya gerekçe" />
        </div>
        <label className="check" htmlFor="f-anom">
          <input id="f-anom" type="checkbox" checked={anomaliesOnly} onChange={(e: ChangeEvent<HTMLInputElement>) => setAnomaliesOnly(e.target.checked)} />
          Yalnızca anomaliler
        </label>
      </div>

      <p className="muted" aria-live="polite">{shown.length} / {findings.length} bulgu gösteriliyor.</p>
      {shown.length === 0 && <p className="empty">Bu filtrelerle eşleşen bulgu yok.</p>}
      <ul className="cards">
        {shown.map((f) => (
          <li key={f.id}>
            <article className={`card finding sev-${f.severity}`}>
              <header>
                <SeverityBadge severity={f.severity} />
                {f.category !== "anomaly" && <span className="tag">{categoryLabel(f.category)}</span>}
                {f.is_anomaly && <span className="tag tag-anomaly">Anomali</span>}
                <code className="code">{f.code}</code>
              </header>
              <h4>{f.title}</h4>
              <p>{f.rationale}</p>
              {f.affected.length > 0 && (
                <p className="chips" aria-label="İlgili varlıklar">{f.affected.map((a) => <span key={describeValue(a)} className="chip">{describeValue(a)}</span>)}</p>
              )}
              {f.basis.length > 0 && (
                <details>
                  <summary>Dayanak (feature değerleri)</summary>
                  <dl className="facts">
                    {f.basis.map((b) => <div key={b.feature}><dt><code>{b.feature}</code></dt><dd>{describeValue(b.value)}</dd></div>)}
                  </dl>
                </details>
              )}
            </article>
          </li>
        ))}
      </ul>
    </section>
  );
}
