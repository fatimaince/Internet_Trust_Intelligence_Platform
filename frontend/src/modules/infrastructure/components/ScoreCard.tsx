import { describeConfidence, describeRisk } from "../lib/scores.ts";
import type { ScoreDescription } from "../lib/scores.ts";
import type { AnalysisView } from "../types/api.ts";

function ScorePanel({
  description,
  title,
  plainExplanation,
  footnote,
}: {
  description: ScoreDescription;
  title: string;
  plainExplanation: string;
  footnote: string;
}) {
  return (
    <article className={"score-panel tone-" + description.tone}>
      <p className="eyebrow">{title}</p>
      <div className="score-main-line">
        <strong className="score-value">{description.value}</strong>
        <span className="score-label">{description.label}</span>
      </div>
      {description.percent !== null && (
        <div className="meter" role="img" aria-label={title + ": " + description.value}>
          <div className="meter-fill" style={{ width: description.percent + "%" }} />
        </div>
      )}
      <p className="score-detail">{plainExplanation}</p>
      <p className="score-footnote">{footnote}</p>
    </article>
  );
}

export function ScoreCard({ analysis }: { analysis: AnalysisView }) {
  const risk = describeRisk(analysis.risk, analysis.status);
  const confidence = describeConfidence(analysis.confidence, analysis.status);

  const riskExplanation = analysis.risk.score === null
    ? "The system could not calculate a risk score because no IP address information was available."
    : analysis.risk.score === 0
      ? "No indicators contributing to the risk score were found in this analysis. This does not prove that the site is safe in every respect."
      : "This score is calculated by weighting the detected network indicators according to defined rules. It is not the probability that the site is malicious.";

  const confidenceExplanation = analysis.confidence.score === null
    ? "Data completeness could not be calculated."
    : analysis.confidence.score < 40
      ? "The collected information is limited. Do not treat the result as definitive; missing data should be verified."
      : analysis.confidence.score < 70
        ? "Some information is available, but gaps remain. Consider the result alongside other sources."
        : "The collected information is largely sufficient for this analysis. This score describes data sufficiency, not website safety.";

  return (
    <section className="scores friendly-scores" aria-label="Analysis scores">
      <ScorePanel
        description={risk}
        title="1 · Infrastructure risk score"
        plainExplanation={riskExplanation}
        footnote="A higher score indicates more or more significant risk indicators. It is not conclusive on its own."
      />
      <ScorePanel
        description={confidence}
        title="2 · Data confidence"
        plainExplanation={confidenceExplanation}
        footnote="This score describes the coverage and consistency of the analysis data. It is different from the risk score."
      />
    </section>
  );
}
