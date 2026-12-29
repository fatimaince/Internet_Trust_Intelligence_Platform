import { useMemo, useState } from "react";
import type { ChangeEvent } from "react";
import { formatDateTime, sourceLabel } from "../lib/format.ts";
import { formatRaw, groupEvidence } from "../lib/evidence.ts";
import type { EvidenceResponse } from "../types/api.ts";
import { SeverityBadge } from "./Badges.tsx";

const SOURCE_HELP: Record<string, string> = {
  dns: "Alan adının hangi IP adreslerine yönlendiğini gösteren DNS yanıtı.",
  team_cymru_dns: "IP adresini internete duyuran ağ numarası ve ağ aralığı bilgisi. Bu kaynak fiziksel konum tespiti yapmaz.",
  analysis_history: "Bu alan adının önceki kontrollerinden alınan karşılaştırma bilgisi.",
};

export function EvidenceList({ data }: { data: EvidenceResponse }) {
  const [source, setSource] = useState("");
  const sources = useMemo(
    () => [...new Set(data.items.map((item) => item.source).filter((value): value is NonNullable<typeof value> => !!value))],
    [data.items],
  );
  const groups = useMemo(
    () => groupEvidence(data.items.filter((item) => !source || item.source === source)),
    [data.items, source],
  );

  return (
    <section aria-label="Analiz kanıtları">
      <p className="plain-intro">
        Kanıtlar, sistemin hangi gerçek kaydı gördüğünü gösterir. Bir bulgunun neden yazıldığını doğrulamak için kullanılır;
        tek bir kayıt tek başına sitenin zararlı olduğunu kanıtlamaz.
      </p>

      {data.source_summary.length > 0 && (
        <div className="source-summary-grid">
          {data.source_summary.map((item) => (
            <article key={item.source_code}>
              <span>{sourceLabel(item.source_code)}</span>
              <strong>{item.evidence_count}</strong>
              <small>{item.entity_count} farklı adres veya kayıt</small>
              <p>{SOURCE_HELP[item.source_code] ?? "Analizde kullanılan veri kaynağı."}</p>
              <small>İlk kayıt: {formatDateTime(item.first_observed_at)} · Son kayıt: {formatDateTime(item.last_observed_at)}</small>
            </article>
          ))}
        </div>
      )}

      <div className="filters">
        <div className="field">
          <label htmlFor="f-source">Kaynağa göre göster</label>
          <select id="f-source" value={source} onChange={(event: ChangeEvent<HTMLSelectElement>) => setSource(event.target.value)}>
            <option value="">Tüm kaynaklar</option>
            {sources.map((value) => <option key={value} value={value}>{sourceLabel(value)}</option>)}
          </select>
        </div>
      </div>

      {groups.length === 0 && <p className="empty">Gösterilecek kanıt yok.</p>}
      {groups.map((group) => (
        <section key={group.findingId ?? group.findingCode} className="evidence-group" aria-label="Bir bulguya ait kanıtlar">
          <h4>{group.items[0]?.finding_code ? "Bulgu: " + group.items[0].finding_code : "İlişkilendirilmiş bulgu yok"} <span className="muted">({group.items.length} kayıt)</span></h4>
          <ul className="cards">
            {group.items.map((item) => {
              const raw = formatRaw(item.raw);
              return (
                <li key={item.id}>
                  <article className="card evidence">
                    <header>
                      <span className="tag">{sourceLabel(item.source)}</span>
                      <SeverityBadge severity={item.severity} />
                      <code className="code">{item.entity}</code>
                    </header>
                    <p>{item.description}</p>
                    <p className="muted">Kayıt zamanı: {formatDateTime(item.observed_at)}</p>
                    {raw && <details><summary>Ham veri kaydını göster</summary><pre>{raw}</pre></details>}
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
