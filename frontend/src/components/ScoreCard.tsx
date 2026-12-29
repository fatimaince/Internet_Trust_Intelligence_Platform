import { describeConfidence, describeRisk } from "../lib/scores.ts";
import type { ScoreDescription } from "../lib/scores.ts";
import type { AnalysisView } from "../types/api.ts";

function ScorePanel({ d }: { d: ScoreDescription }) {
  return (
    <div className={`score-panel tone-${d.tone}`}>
      <h3>{d.title}</h3>
      <p className="score-value">{d.value}</p>
      <p className="score-label">{d.label}</p>
      {d.percent !== null && (
        <div className="meter" role="img" aria-label={`${d.title}: ${d.value}`}>
          <div className="meter-fill" style={{ width: `${d.percent}%` }} />
        </div>
      )}
      <p className="score-detail">{d.detail}</p>
    </div>
  );
}

/** Risk ve Güven bilinçli olarak ayrı paneller: risk altyapının risk düzeyi, güven sonucun güvenilirliğidir. */
export function ScoreCard({ analysis }: { analysis: AnalysisView }) {
  return (
    <section className="scores" aria-label="Skorlar">
      <ScorePanel d={describeRisk(analysis.risk, analysis.status)} />
      <ScorePanel d={describeConfidence(analysis.confidence, analysis.status)} />
    </section>
  );
}
