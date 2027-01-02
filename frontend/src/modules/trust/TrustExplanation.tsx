import type { AssessmentDetail } from "../../types/integration";
import { explainTrust, type Blocker, type ModuleName } from "./explain";
import "./trust.css";

const labels: Record<ModuleName, string> = {
  domain: "Domain", infrastructure: "Infrastructure", behavior: "Behavior", reputation: "Reputation",
};
const number = (value: number) => new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 }).format(value);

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
  const { contributions: rows, floorAverage } = explainTrust(detail);
  return (
    <>
      <h3>How was this score calculated?</h3>
      {rows ? (
        <>
          <p>{rows[0].points > 0
            ? `The largest contribution came from the ${labels[rows[0].module]} module. Each module adds its weighted risk to the total.`
            : "No module contributed to the risk score."}</p>
          <ul>
            {rows.map(row => (
              <li key={row.module}>
                <div className="trust-row">
                  <strong>{labels[row.module]}</strong>
                  <span>Module risk {number(row.risk)} / 100</span>
                  <b>to risk {row.points > 0 ? "+" : ""}{number(row.points)} points</b>
                </div>
                <div className="trust-track" aria-hidden="true"><i style={{ width: `${row.risk}%` }} /></div>
              </li>
            ))}
          </ul>
        </>
      ) : (
        <>
          <p>{floorAverage === null
            ? "Contributions are unavailable for this scoring model. Individual module risks are shown below."
            : `Threat sources reported a serious record for this address. The average of the modules would be ${number(floorAverage)}, but the Reputation risk is used so that the threat is not hidden.`}</p>
          <ul>
            {modules.map(item => (
              <li key={item.module_run_id} className="trust-row">
                <strong>{labels[item.module]}</strong>
                <span>{item.risk_score === null ? "Not calculated" : `Module risk ${number(item.risk_score)} / 100`}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      {trust.risk_score !== null && trust.trust_score !== null && (
        <p>Trust score = 100 − total risk: 100 − {number(trust.risk_score)} = {number(trust.trust_score)}</p>
      )}
      <p className="trust-note">A high trust score is not a security guarantee. It is based only on the data collected.</p>
    </>
  );
}

function Missing({ detail }: { detail: AssessmentDetail }) {
  const { blockers } = explainTrust(detail);
  return (
    <>
      <h3>Why could the score not be calculated?</h3>
      {blockers.length ? (
        <>
          <p>Not enough module results were available to calculate a unified score. Missing modules:</p>
          <Blockers items={blockers} label="Missing modules" />
        </>
      ) : <p>The unified score has not been calculated yet.</p>}
      <p className="trust-note">The absence of a score does not mean that the address is safe.</p>
    </>
  );
}

export default function TrustExplanation({ detail }: { detail: AssessmentDetail }) {
  return (
    <section className="trust-explanation" aria-label="Trust score explanation">
      {detail.trust.status === "calculated" ? <Calculated detail={detail} /> : <Missing detail={detail} />}
    </section>
  );
}
