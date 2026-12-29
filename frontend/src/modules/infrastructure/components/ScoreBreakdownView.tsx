import { componentLabel, formatScore } from "../lib/format.ts";
import { plainRuleLabel } from "../lib/explanations.ts";
import type { ScoreBreakdown } from "../types/api.ts";
import { SeverityBadge } from "./Badges.tsx";

export function ScoreBreakdownView({ breakdown }: { breakdown: ScoreBreakdown }) {
  const { risk, confidence } = breakdown;
  return (
    <details className="breakdown friendly-breakdown">
      <summary>Puanlar hangi kurallara göre hesaplandı? (teknik açıklama)</summary>

      <h4>Risk puanına katkı veren işaretler</h4>
      {risk.contributions.length === 0 ? (
        <p className="muted">Risk puanı oluşturan bir bulgu yok. Veri eksikliği ve normal altyapı özellikleri risk puanını artırmaz.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Bulgu</th><th>Önem</th><th>Ham puan</th><th>Toplam puana etkisi</th><th>Açıklama</th></tr></thead>
            <tbody>
              {risk.contributions.map((item) => (
                <tr key={item.code}>
                  <td>{plainRuleLabel(item.code)}</td>
                  <td><SeverityBadge severity={item.severity} /></td>
                  <td>{formatScore(item.points)}</td>
                  <td>{item.counted ? formatScore(item.marginal) : "Aynı kanıt nedeniyle tekrar sayılmadı"}</td>
                  <td>{item.note || "Puanlama kuralına göre hesaba katıldı."}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {risk.notes.map((note) => <p key={note} className="muted">{note}</p>)}

      <h4>Veri güvenilirliği puanının bileşenleri</h4>
      <p className="muted">Bu bileşenler risk puanını değil, analizde kullanılan verinin kapsamını ve tutarlılığını etkiler.</p>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Kontrol edilen konu</th><th>Değerlendirme</th><th>Ağırlık</th><th>Puan</th><th>Açıklama</th></tr></thead>
          <tbody>
            {confidence.components.map((item) => (
              <tr key={item.name}>
                <td>{componentLabel(item.name)}</td>
                <td>{item.value === null ? "Uygulanamadı" : formatScore(item.value)}</td>
                <td>{formatScore(item.effective_weight)}</td>
                <td>{formatScore(item.points)}</td>
                <td>{item.note || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {confidence.caps_applied.length > 0 && (
        <p className="muted">Veri eksikliği nedeniyle güven puanına bir üst sınır uygulandı. Bu, eldeki bilginin sonucu kesinleştirmeye yetmediğini gösterir.</p>
      )}
    </details>
  );
}
