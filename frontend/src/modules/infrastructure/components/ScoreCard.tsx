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
    ? "IP adresi bilgisi alınamadığı için sistem risk puanı hesaplayamadı."
    : analysis.risk.score === 0
      ? "Bu analizde risk puanı oluşturan bir işaret bulunmadı. Bu, sitenin bütün yönleriyle güvenli olduğunun kanıtı değildir."
      : "Bu puan, bulunan ağ işaretlerinin belirlenen kurallara göre ağırlıklandırılmasıyla oluşur. Sitenin zararlı olma olasılığı yüzdesi değildir.";

  const confidenceExplanation = analysis.confidence.score === null
    ? "Verinin ne kadar eksiksiz olduğu hesaplanamadı."
    : analysis.confidence.score < 40
      ? "Toplanan bilgi sınırlı. Sonucu kesin kabul etmeyin; eksik verileri doğrulamak gerekir."
      : analysis.confidence.score < 70
        ? "Bazı bilgiler mevcut ancak eksikler var. Sonucu başka kaynaklarla birlikte değerlendirin."
        : "Toplanan bilgiler bu analiz için büyük ölçüde yeterli. Bu puan sitenin güvenliğini değil, verinin yeterliliğini anlatır.";

  return (
    <section className="scores friendly-scores" aria-label="Analiz puanları">
      <ScorePanel
        description={risk}
        title="1 · Altyapı risk puanı"
        plainExplanation={riskExplanation}
        footnote="Yüksek puan, daha fazla veya daha önemli risk işareti bulunduğunu ifade eder. Tek başına kesin hüküm değildir."
      />
      <ScorePanel
        description={confidence}
        title="2 · Verinin güvenilirliği"
        plainExplanation={confidenceExplanation}
        footnote="Bu puan, analizdeki verinin kapsamını ve tutarlılığını anlatır. Risk puanından farklıdır."
      />
    </section>
  );
}
