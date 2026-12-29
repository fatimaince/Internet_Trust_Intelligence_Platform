import { useMemo, useState } from "react";
import type { ChangeEvent } from "react";
import { formatDateTime, sourceLabel } from "../lib/format.ts";
import { formatRaw, groupEvidence } from "../lib/evidence.ts";
import type { EvidenceResponse } from "../types/api.ts";
import { SeverityBadge } from "./Badges.tsx";

export function EvidenceList({ data }: { data: EvidenceResponse }) {
  const [source, setSource] = useState("");
  const sources = useMemo(() => [...new Set(data.items.map((i) => i.source).filter((s): s is NonNullable<typeof s> => !!s))], [data.items]);
  const groups = useMemo(() => groupEvidence(data.items.filter((i) => !source || i.source === source)), [data.items, source]);

  return (
    <section aria-label="Kanıtlar">
      <p className="muted">
        Her kanıt; hangi kaynaktan, ne zaman ve hangi varlık için elde edildiğini gösterir. Ham veri yalnızca bulguyu doğrulamaya yetecek kadardır.
      </p>

      {data.source_summary.length > 0 && (
        <div className="table-wrap">
          <table>
            <caption>Kaynak kullanım özeti</caption>
            <thead><tr><th>Kaynak</th><th>Kanıt</th><th>Varlık</th><th>İlk gözlem</th><th>Son gözlem</th></tr></thead>
            <tbody>
              {data.source_summary.map((s) => (
                <tr key={s.source_code}>
                  <td>{sourceLabel(s.source_code)}</td><td>{s.evidence_count}</td><td>{s.entity_count}</td>
                  <td>{formatDateTime(s.first_observed_at)}</td><td>{formatDateTime(s.last_observed_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="filters">
        <div className="field">
          <label htmlFor="f-source">Kaynak</label>
          <select id="f-source" value={source} onChange={(e: ChangeEvent<HTMLSelectElement>) => setSource(e.target.value)}>
            <option value="">Tümü</option>
            {sources.map((s) => <option key={s} value={s}>{sourceLabel(s)}</option>)}
          </select>
        </div>
      </div>

      {groups.length === 0 && <p className="empty">Gösterilecek kanıt yok.</p>}
      {groups.map((g) => (
        <section key={g.findingId ?? g.findingCode} className="evidence-group" aria-label={`${g.findingCode} kanıtları`}>
          <h4><code>{g.findingCode}</code> <span className="muted">({g.items.length} kanıt)</span></h4>
          <ul className="cards">
            {g.items.map((e) => {
              const raw = formatRaw(e.raw);
              return (
                <li key={e.id}>
                  <article className="card evidence">
                    <header>
                      <span className={`tag source-${e.source ?? "unknown"}`}>{sourceLabel(e.source)}</span>
                      <SeverityBadge severity={e.severity} />
                      <code className="code">{e.entity}</code>
                    </header>
                    <p>{e.description}</p>
                    <p className="muted">Gözlem zamanı: {formatDateTime(e.observed_at)}</p>
                    {raw && <details><summary>Ham veri</summary><pre>{raw}</pre></details>}
                  </article>
                </li>
              );
            })}
          </ul>
        </section>
      ))}
    </section>
  );
}
