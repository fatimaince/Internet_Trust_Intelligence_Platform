import type { BehaviorReport } from "../types/api";
import { formatDate } from "../lib/format";

const severityLabels: Record<string, string> = {
  info: "Bilgi",
  low: "Düşük",
  medium: "Orta",
  high: "Yüksek",
  critical: "Kritik",
};

const categoryLabels = {
  characteristic: "Gözlem", anomaly: "Anomali", indicator: "Gösterge", data_quality: "Veri kalitesi",
};

export function FindingsList({ result }: { result: BehaviorReport }) {
  const observed = result.normalized_data.status_code != null || result.normalized_data.redirect_count > 0;
  const points = result.risk_contributions ?? {};
  const references = new Map(result.references?.map(ref => [ref.code, ref]));
  const findings = [...result.analysis.findings].sort(
    (a, b) => (points[b.code] ?? 0) - (points[a.code] ?? 0),
  );
  return (
    <section className="behavior-panel behavior-findings-panel">
      <div className="behavior-findings-heading"><div><div className="behavior-overline">KURAL SONUÇLARI</div><h3>Analiz bulguları</h3></div><span>{findings.length} bulgu</span></div>
      {findings.length ? (
        <div className="behavior-findings-list">
          {findings.map((finding, index) => {
            const ref = references.get(finding.code);
            return (
              <article className="behavior-finding" key={`${finding.code}-${index}`}>
                <div className="behavior-finding-meta">
                  <span className={`behavior-severity ${finding.severity}`}>{severityLabels[finding.severity] ?? finding.severity}</span>
                  <span>{finding.is_anomaly ? "Anomali" : categoryLabels[finding.category]}</span><code>{finding.code}</code>
                </div>
                <h4>{finding.title}</h4>{"rationale" in finding && <p>{finding.rationale}</p>}
                {ref?.evidence_id ? <details>
                  <summary>Kayıtlı HTTP kanıtı</summary>
                  <p>{ref.description} · {formatDate(result.analysis.observed_at)}</p>
                  <p className="behavior-id">Kanıt kimliği · {ref.evidence_id}</p>
                </details> : null}
                {"basis" in finding && finding.basis.length > 0 && <details>
                  <summary>Kanıt özeti</summary>
                  <p>{observed ? "HTTP gözlemi" : "Toplama kaydı"} · {formatDate(result.analysis.observed_at)}</p>
                  <ul>{finding.basis.map(({ feature, value }, i) => (
                    <li key={i}>{String(feature)} · {typeof value === "boolean" ? (value ? "Evet" : "Hayır")
                      : typeof value === "number" ? value : value == null ? "Veri yok" : "Ayrıntı gizlendi"}</li>
                  ))}</ul>
                </details>}
              </article>
            );
          })}
        </div>
      ) : <p className="behavior-muted">Bu gözlem için kural bulgusu üretilmedi.</p>}
    </section>
  );
}
