import type { AssessmentDetail } from "../../types/integration";
import { explainTrust, type Blocker, type ModuleName } from "./explain";
import "./trust.css";

const labels: Record<ModuleName, string> = {
  domain: "Domain", infrastructure: "Infrastructure", behavior: "Behavior", reputation: "Reputation",
};
const number = (value: number) => new Intl.NumberFormat("tr-TR", { maximumFractionDigits: 2 }).format(value);

function Blockers({ items, label }: { items: Blocker[]; label: string }) {
  return (
    <ul aria-label={label}>
      {items.map(item => (
        <li key={item.module}><strong>{labels[item.module]}</strong> <span>{item.reason}</span></li>
      ))}
    </ul>
  );
}

function Calculated({ detail }: { detail: AssessmentDetail }) {
  const { trust, modules } = detail;
  const { contributions: rows, blockers, provisional, floorAverage } = explainTrust(detail);
  const noThreatData = modules.some(item => item.module === "reputation" && item.risk_score === null);
  return (
    <>
      <h3>{provisional ? "Geçici skor nasıl oluştu?" : "Bu puan nasıl oluştu?"}</h3>
      {provisional && (
        <>
          <p>Bu puan eldeki sonuçlarla hesaplandı, veri tamamlanınca değişebilir. Riski olmayan modül hesaba katılmaz, sıfır risk sayılmaz. Eksik veya kısmi kalanlar:</p>
          <Blockers items={blockers} label="Eksik modüller" />
          {noThreatData && <p><strong>Dikkat:</strong> Tehdit kaynaklarından yeterli bilgi alınamadı. Puan gerçekte olduğundan iyi görünebilir.</p>}
        </>
      )}
      {rows ? (
        <>
          <p>{rows[0].points > 0
            ? `En büyük pay ${labels[rows[0].module]} modülünden geldi. Her modülün riski, ağırlığı kadar toplam riske eklenir.`
            : "Hiçbir modül risk puanı eklemedi."}</p>
          <ul>
            {rows.map(row => (
              <li key={row.module}>
                <div className="trust-row">
                  <strong>{labels[row.module]}</strong>
                  <span>Modül riski {number(row.risk)} / 100</span>
                  <b>riske {row.points > 0 ? "+" : ""}{number(row.points)} puan</b>
                </div>
                <div className="trust-track" aria-hidden="true"><i style={{ width: `${row.risk}%` }} /></div>
              </li>
            ))}
          </ul>
        </>
      ) : (
        <>
          <p>{floorAverage === null
            ? "Bu skor modeli için katkı payları gösterilemiyor. Modüllerin kendi riskleri aşağıda."
            : `Tehdit kaynakları bu adres için ciddi bir kayıt bildirdi. Modüllerin ortalaması ${number(floorAverage)} olurdu, ancak tehdit gizlenmesin diye Reputation riski esas alındı.`}</p>
          <ul>
            {modules.map(item => (
              <li key={item.module_run_id} className="trust-row">
                <strong>{labels[item.module]}</strong>
                <span>{item.risk_score === null ? "Hesaplanamadı" : `Modül riski ${number(item.risk_score)} / 100`}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      {trust.risk_score !== null && trust.trust_score !== null && (
        <p>Güven puanı = 100 − toplam risk: 100 − {number(trust.risk_score)} = {number(trust.trust_score)}</p>
      )}
      <p className="trust-note">Yüksek güven puanı güvenlik garantisi değildir. Yalnızca toplanan verilere dayanır.</p>
    </>
  );
}

function Missing({ detail }: { detail: AssessmentDetail }) {
  const { blockers } = explainTrust(detail);
  return (
    <>
      <h3>Puan neden hesaplanamadı?</h3>
      {blockers.length ? (
        <>
          <p>Ortak puan için yeterli sayıda modül sonucu alınamadı. Eksik kalanlar:</p>
          <Blockers items={blockers} label="Eksik modüller" />
        </>
      ) : <p>Ortak puan henüz hesaplanmadı.</p>}
      <p className="trust-note">Puanın olmaması, adresin güvenli olduğu anlamına gelmez.</p>
    </>
  );
}

export default function TrustExplanation({ detail }: { detail: AssessmentDetail }) {
  return (
    <section className="trust-explanation" aria-label="Güven puanı açıklaması">
      {detail.trust.status === "calculated" ? <Calculated detail={detail} /> : <Missing detail={detail} />}
    </section>
  );
}
