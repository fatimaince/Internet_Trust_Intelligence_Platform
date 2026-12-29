import { formatDateTime, formatScore, statusLabel } from "../lib/format.ts";
import { routeToHash } from "../lib/route.ts";
import type { AnalysisView } from "../types/api.ts";

export function HistoryTable({ items }: { items: AnalysisView[] }) {
  if (items.length === 0) return <p className="empty">Henüz analiz yok. Yukarıdan bir alan adı analiz edin.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Alan adı</th><th>Durum</th><th>Risk</th><th>Güven</th><th>Tarih</th></tr></thead>
        <tbody>
          {items.map((a) => (
            <tr key={a.id}>
              <td><a href={routeToHash({ name: "analysis", id: a.id })}>{a.domain}</a></td>
              <td>{statusLabel(a.status)}</td>
              <td>{a.status === "completed" || a.status === "failed" ? (a.risk.score === null ? "değerlendirilemedi" : formatScore(a.risk.score)) : "…"}</td>
              <td>{a.status === "completed" || a.status === "failed" ? formatScore(a.confidence.score) : "…"}</td>
              <td>{formatDateTime(a.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
