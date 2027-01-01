import type {
  DomainAnalysisView,
  DomainEvidenceView,
  DomainFindingView,
} from "../types/api";

import { formatDate } from "../lib/format";

interface AnalysisReportProps {
  analysis: DomainAnalysisView;
  findings: DomainFindingView[];
  evidence: DomainEvidenceView[];
  detailsLoading: boolean;
  detailsError: string;
}

function getRiskLabel(score: number | null | undefined): string {
  if (score == null) return "Değerlendirilmedi";
  if (score >= 75) return "Kritik Risk";
  if (score >= 50) return "Yüksek Risk";
  if (score >= 25) return "Orta Risk";
  return "Düşük Risk";
}

function getConfidenceLabel(score: number | null | undefined): string {
  if (score == null) return "Değerlendirilmedi";
  if (score >= 75) return "Yüksek Güven";
  if (score >= 45) return "Orta Güven";
  return "Düşük Güven";
}

function getSeverityLabel(severity: DomainFindingView["severity"]): string {
  const labels: Record<DomainFindingView["severity"], string> = {
    critical: "KRİTİK",
    high: "YÜKSEK",
    medium: "ORTA",
    low: "DÜŞÜK",
    info: "BİLGİ",
  };
  return labels[severity];
}

function getFindingDetails(finding: DomainFindingView) {
  if (finding.code === "CT_CERTIFICATE_VOLUME_HIGH") {
    return {
      detected: "Alan adında olağan dışı derecede yüksek sayıda sertifika tespit edildi.",
      why: "Yüksek sertifika hacmi; karmaşık bir altyapıya, sık yapılan değişikliklere veya olası kötüye kullanıma işaret edebilir.",
      impact: "Sertifika faaliyetleri yönetilmediğinde kimliğe bürünme veya yetkisiz sertifika kullanımı riskini artırabilir.",
      action: "Sertifika oluşturma geçmişini inceleyin ve sertifikaların yetkili alan adları ile hizmetlere ait olduğunu doğrulayın.",
    };
  }

  return {
    detected: finding.rationale || "Analiz sırasında bu güvenlik sinyali tespit edildi.",
    why: "Bu bulgunun önemi, ilgili sistem ve altyapı bağlamında ayrıca değerlendirilmelidir.",
    impact: "Olası etki mevcut kanıtlar ve sistem bağlamı doğrulanmadan kesin olarak belirlenemez.",
    action: "İlgili varlığı ve destekleyici kanıtları inceleyerek bulgunun geçerliliğini doğrulayın.",
  };
}

function getExecutiveSummary(
  summary: string | null | undefined,
  findings: DomainFindingView[],
): string {
  if (summary?.trim()) return summary;
  if (findings.length === 0) {
    return "Tanımlı analiz kurallarına göre belirgin bir güvenlik bulgusu tespit edilmedi. Bu sonuç, alan adının kesin olarak güvenli olduğu anlamına gelmez.";
  }
  const mediumOrAbove = findings.filter((item) =>
    ["critical", "high", "medium"].includes(item.severity),
  ).length;
  return `Analiz kapsamında ${findings.length} güvenlik bulgusu tespit edildi. Bunların ${mediumOrAbove} tanesi orta veya daha yüksek önem seviyesinde. Bulguların ayrıntıları ve önerilen aksiyonlar aşağıda sunulmuştur.`;
}

function FindingCard({ finding }: { finding: DomainFindingView }) {
  const details = getFindingDetails(finding);

  return (
    <article className="domain-report-record domain-report-finding-record">
      <div className="domain-report-record-topline">
        <span className={`severity-${finding.severity}`}>{getSeverityLabel(finding.severity)}</span>
        <small>{finding.code}</small>
      </div>
      <h3>{finding.title}</h3>
      <div className="domain-report-detail-list">
        <div className="domain-report-detail-item">
          <span className="domain-report-detail-icon" aria-hidden="true">⌕</span>
          <div><strong>Ne Tespit Edildi?</strong><p>{details.detected}</p></div>
        </div>
        <div className="domain-report-detail-item">
          <span className="domain-report-detail-icon" aria-hidden="true">ⓘ</span>
          <div><strong>Neden Önemli?</strong><p>{details.why}</p></div>
        </div>
        <div className="domain-report-detail-item impact">
          <span className="domain-report-detail-icon" aria-hidden="true">⚠</span>
          <div><strong>Olası Etki</strong><p>{details.impact}</p></div>
        </div>
        <div className="domain-report-detail-item action">
          <span className="domain-report-detail-icon" aria-hidden="true">ϟ</span>
          <div><strong>Önerilen Aksiyon</strong><p>{details.action}</p></div>
        </div>
      </div>
      {finding.entity && <small className="domain-report-entity">İlgili varlık: {finding.entity}</small>}
    </article>
  );
}

function EvidenceCard({ item }: { item: DomainEvidenceView }) {
  return (
    <article className="domain-report-record">
      <div className="domain-report-record-topline">
        <strong>{item.source || "Bilinmeyen kaynak"}</strong>
        <span className={`severity-${item.severity}`}>{getSeverityLabel(item.severity)}</span>
      </div>
      <p>{item.description}</p>
      <small>Gözlem tarihi: {formatDate(item.observed_at)}</small>
      {item.entity && <small className="domain-report-entity">İlgili varlık: {item.entity}</small>}
    </article>
  );
}

export default function AnalysisReport({
  analysis,
  findings,
  evidence,
  detailsLoading,
  detailsError,
}: AnalysisReportProps) {
  const count = (severity: DomainFindingView["severity"]) =>
    findings.filter((finding) => finding.severity === severity).length;

  const criticalCount = count("critical");
  const highCount = count("high");
  const mediumCount = count("medium");
  const lowInfoCount = count("low") + count("info");
  const informationalCount = count("info");
  const reviewCount = findings.length - informationalCount;
  const riskScore = analysis.risk?.score;
  const confidenceScore = analysis.confidence?.score;
  const scoreWidth = (value: number | null | undefined) =>
    `${Math.max(0, Math.min(100, value ?? 0))}%`;

  const statusText = analysis.status === "completed"
    ? "Tamamlandı"
    : analysis.status === "running"
      ? "Devam Ediyor"
      : analysis.status === "pending"
        ? "Beklemede"
        : "Başarısız";
  const statusClass = analysis.status === "failed"
    ? "is-failed"
    : analysis.status === "completed"
      ? ""
      : "is-running";

  const riskTotal = findings.length;
  const mediumAngle = riskTotal ? (mediumCount / riskTotal) * 360 : 0;
  const highAngle = riskTotal ? (highCount / riskTotal) * 360 : 0;
  const criticalAngle = riskTotal ? (criticalCount / riskTotal) * 360 : 0;
  const lowAngle = riskTotal ? (lowInfoCount / riskTotal) * 360 : 0;
  const donutStyle = {
    background: riskTotal
      ? `conic-gradient(#f36d83 0deg ${criticalAngle}deg, #f49a65 ${criticalAngle}deg ${criticalAngle + highAngle}deg, #f2c742 ${criticalAngle + highAngle}deg ${criticalAngle + highAngle + mediumAngle}deg, #35d2b6 ${criticalAngle + highAngle + mediumAngle}deg ${criticalAngle + highAngle + mediumAngle + lowAngle}deg)`
      : "conic-gradient(rgba(130,165,190,.2) 0deg 360deg)",
  };

  const summary = getExecutiveSummary(analysis.summary, findings);
  const firstFinding = findings[0];

  return (
    <main className="domain-analysis-page domain-report-modern">
      <header className="domain-report-header">
        <div className="domain-report-identity">
          <div className="domain-report-globe" aria-hidden="true">◎</div>
          <div>
            <p className="domain-report-eyebrow">ALAN ADI İSTİHBARATI / GÜVENLİK RAPORU</p>
            <h1 className="domain-report-domain">{analysis.domain}</h1>
            <p className="domain-report-subtitle">Alan adı güvenlik durumu ve güvenilirlik değerlendirmesi</p>
          </div>
        </div>
        <div className="domain-report-meta">
          <span className={`domain-report-status-pill ${statusClass}`}>{statusText}</span>
          <div className="domain-report-meta-item">
            <span className="domain-report-meta-label">Analiz Tarihi</span>
            <strong className="domain-report-meta-value">{formatDate(analysis.completed_at || analysis.created_at)}</strong>
          </div>
          <div className="domain-report-meta-item">
            <span className="domain-report-meta-label">Analiz Kimliği</span>
            <strong className="domain-report-meta-value">{analysis.id}</strong>
          </div>
        </div>
      </header>

      <section className="domain-report-score-grid" aria-label="Değerlendirme puanları">
        <article className="domain-report-score-card">
          <div className="domain-report-score-icon" aria-hidden="true">♢</div>
          <div className="domain-report-score-content">
            <div className="domain-report-score-top">
              <span className="domain-report-score-label">Risk Puanı</span>
              <span className="domain-report-score-tag">{getRiskLabel(riskScore)}</span>
            </div>
            <div className="domain-report-score-value">{riskScore == null ? "—" : Math.round(riskScore)} <span>/ 100</span></div>
            <div className="domain-report-score-track"><span style={{ width: scoreWidth(riskScore) }} /></div>
            <p className="domain-report-score-note">Puan yükseldikçe risk seviyesi artar.</p>
          </div>
        </article>

        <article className="domain-report-score-card confidence">
          <div className="domain-report-score-icon" aria-hidden="true">◎</div>
          <div className="domain-report-score-content">
            <div className="domain-report-score-top">
              <span className="domain-report-score-label">Güven Puanı</span>
              <span className="domain-report-score-tag">{getConfidenceLabel(confidenceScore)}</span>
            </div>
            <div className="domain-report-score-value">{confidenceScore == null ? "—" : Math.round(confidenceScore)} <span>/ 100</span></div>
            <div className="domain-report-score-track"><span style={{ width: scoreWidth(confidenceScore) }} /></div>
            <p className="domain-report-score-note">Analiz verilerinin kalitesi ve kapsamına dayanır.</p>
          </div>
        </article>
      </section>

      {(analysis.status === "pending" || analysis.status === "running") && (
        <section className="domain-report-status">
          <span className="domain-report-kicker">DEĞERLENDİRME DURUMU</span>
          <h2>Analiz devam ediyor</h2>
          <p>Değerlendirme tamamlandığında sonuçlar otomatik olarak güncellenecektir.</p>
        </section>
      )}

      {analysis.status === "failed" && (
        <section className="domain-report-status" role="alert">
          <span className="domain-report-kicker">DEĞERLENDİRME BAŞARISIZ</span>
          <h2>Analiz tamamlanamadı</h2>
          <p>{analysis.error_message || "Analiz servisi bir hata döndürdü. Lütfen tekrar deneyin."}</p>
        </section>
      )}

      {analysis.status === "completed" && (
        <>
          {(detailsLoading || detailsError) && (
            <div className="domain-report-feedback">
              {detailsLoading && <p aria-live="polite">Analiz ayrıntıları yükleniyor...</p>}
              {detailsError && <p role="alert">{detailsError}</p>}
            </div>
          )}

          <section className="domain-report-four-grid" aria-label="Alan adı güvenlik raporu">
            <article className="domain-report-panel domain-report-summary-panel">
              <div className="domain-report-panel-heading">
                <span className="domain-report-kicker">YÖNETİCİ ÖZETİ</span>
                <span className="domain-report-index">01</span>
              </div>
              <h2>Güvenlik Genel Değerlendirmesi</h2>
              <p>{summary}</p>
              <div className="domain-report-summary-facts">
                <div><span className="domain-report-fact-icon">✓</span><strong>Genel Risk</strong><b>{getRiskLabel(riskScore)}</b></div>
                <div><span className="domain-report-fact-icon">▱</span><strong>Önemli Bulgu</strong><b>{findings.length} Bulgu</b></div>
                <div><span className="domain-report-fact-icon">ⓘ</span><strong>Öneri</strong><span>{firstFinding ? "Bulguları inceleyin." : "Mevcut durumu izleyin."}</span></div>
              </div>
              <div className="domain-report-panel-footer"><span className="domain-report-status-dot" />Değerlendirme Tamamlandı</div>
            </article>

            <article className="domain-report-panel domain-report-risk-panel">
              <div className="domain-report-panel-heading">
                <span className="domain-report-kicker">RİSK DAĞILIMI</span>
                <span className="domain-report-count">TOPLAM {findings.length} BULGU</span>
              </div>
              <div className="domain-report-donut-layout">
                <div className="domain-report-donut" style={donutStyle}>
                  <div><strong>{findings.length}</strong><span>Bulgu</span></div>
                </div>
                <div className="domain-report-risk-list">
                  {[
                    { label: "Kritik", value: criticalCount, tone: "critical" },
                    { label: "Yüksek", value: highCount, tone: "high" },
                    { label: "Orta", value: mediumCount, tone: "medium" },
                    { label: "Düşük / Bilgi", value: lowInfoCount, tone: "low" },
                  ].map((item) => (
                    <div className="domain-report-risk-item" key={item.tone}>
                      <div className="domain-report-risk-label">
                        <span><i className={`domain-report-risk-dot ${item.tone}`} />{item.label}</span>
                        <strong>{item.value}</strong>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
              <div className="domain-report-risk-insight">
                <span aria-hidden="true">ⓘ</span>
                <p>{findings.length === 0
                  ? "Mevcut değerlendirmede güvenlik bulgusu tespit edilmedi."
                  : `${findings.length} güvenlik bulgusu tespit edildi. ${criticalCount + highCount === 0 ? "Kritik veya yüksek seviyeli bulgu bulunmuyor." : `${criticalCount + highCount} bulgu yüksek veya kritik seviyede.`}`}</p>
              </div>
            </article>

            <article className="domain-report-panel domain-report-findings-panel">
              <div className="domain-report-panel-heading">
                <span className="domain-report-kicker">GÜVENLİK ANALİZİ</span>
                <span className="domain-report-count">{findings.length} BULGU</span>
              </div>
              <h2>Güvenlik Bulguları</h2>
              <p className="domain-report-panel-description">Tespit edilen sinyaller, önem seviyeleri ve önerilen aksiyonlar.</p>
              {findings.length === 0 ? (
                <div className="domain-report-empty"><span className="domain-report-empty-mark">✓</span><strong>Güvenlik bulgusu yok</strong><p>Mevcut değerlendirmede herhangi bir bulgu tespit edilmedi.</p></div>
              ) : (
                <div className="domain-report-record-list">{findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)}</div>
              )}
            </article>

            <article className="domain-report-panel domain-report-evidence-panel">
              <div className="domain-report-panel-heading">
                <span className="domain-report-kicker">TOPLANAN İSTİHBARAT</span>
                <span className="domain-report-count">{evidence.length} KAYIT</span>
              </div>
              <h2>Kanıtlar ve Veri Kaynakları</h2>
              <p className="domain-report-panel-description">Değerlendirmeyi destekleyen gözlem ve kaynak kayıtları.</p>
              {evidence.length === 0 ? (
                <div className="domain-report-empty"><span className="domain-report-empty-mark">▤</span><strong>Kanıt kaydı bulunamadı</strong><p>Sertifika günlükleri, kara liste kayıtları ve üçüncü taraf istihbarat verileri gibi kaynaklar mevcut olduğunda burada gösterilecektir.</p></div>
              ) : (
                <div className="domain-report-record-list">{evidence.map((item) => <EvidenceCard key={item.id} item={item} />)}</div>
              )}
            </article>
          </section>

          <div className="domain-report-micro-summary" aria-label="Bulgu özeti">
            <span>{informationalCount} Bilgilendirici</span>
            <span>{reviewCount} İnceleme Gerekiyor</span>
          </div>
        </>
      )}
    </main>
  );
}
