import { componentLabel, formatScore, severityLabel } from "../lib/format.ts";
import type { ScoreBreakdown } from "../types/api.ts";
import { SeverityBadge } from "./Badges.tsx";

export function ScoreBreakdownView({ breakdown }: { breakdown: ScoreBreakdown }) {
  const { risk, confidence } = breakdown;
  return (
    <details className="breakdown">
      <summary>Skorlar nasıl hesaplandı?</summary>

      <h4>Risk skoruna katkılar</h4>
      {risk.contributions.length === 0 ? (
        <p className="muted">Risk puanı taşıyan bulgu yok. Eksik veri ve nötr özellikler riski artırmaz.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Bulgu</th><th>Önem</th><th>Puan</th><th>Katkı</th><th>Not</th></tr></thead>
            <tbody>
              {risk.contributions.map((c) => (
                <tr key={c.code}>
                  <td><code>{c.code}</code></td>
                  <td><SeverityBadge severity={c.severity} /></td>
                  <td>{formatScore(c.points)}</td>
                  <td>{c.counted ? formatScore(c.marginal) : "sayılmadı"}</td>
                  <td>{c.note || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {risk.notes.map((n) => <p key={n} className="muted">{n}</p>)}

      <h4>Güven skorunun bileşenleri</h4>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Bileşen</th><th>Değer (0–1)</th><th>Etkin ağırlık</th><th>Puan</th><th>Not</th></tr></thead>
          <tbody>
            {confidence.components.map((c) => (
              <tr key={c.name}>
                <td>{componentLabel(c.name)}</td>
                <td>{c.value === null ? "uygulanamaz" : formatScore(c.value)}</td>
                <td>{formatScore(c.effective_weight)}</td>
                <td>{formatScore(c.points)}</td>
                <td>{c.note || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {confidence.caps_applied.length > 0 && (
        <p className="muted">
          Güven skoru {formatScore(confidence.uncapped_score)} iken veri yetersizliği nedeniyle tavanla sınırlandı ({confidence.caps_applied.join(", ")}).
        </p>
      )}
      <p className="muted">Önem düzeyleri: {["info", "low", "medium", "high", "critical"].map(severityLabel).join(" < ")}.</p>
    </details>
  );
}
