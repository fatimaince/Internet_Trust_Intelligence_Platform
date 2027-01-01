import type { BehaviorReport, CoverageKey } from "../types/api";

const checkLabels: Record<CoverageKey, string> = {
  complete: "Toplama tamamlandı", response: "HTTP yanıtı", timing: "Yanıt süresi",
  protocol: "Bağlantı protokolü", redirects: "Yönlendirme zinciri", content_type: "İçerik türü kontrolü",
  hsts: "HSTS kontrolü", csp: "CSP kontrolü",
};

const storageLabels = {
  saved: "Veritabanına kaydedildi",
  failed: "Kayıt doğrulanamadı",
  conflict: "Kimlik çakışması nedeniyle kaydedilmedi",
  not_attempted: "Kayıt denenmedi",
};

const riskReasons: Record<string, string> = {
  HTTPS_REDIRECT_DOWNGRADE: "Yönlendirme sırasında şifreli bağlantıdan HTTP’ye geçildi.",
  HTTPS_NOT_USED: "Son yanıt şifrelenmeden iletildi.",
  HSTS_NOT_EFFECTIVE: "Tarayıcı sonraki ziyaretlerde HTTPS kullanmaya zorlanmıyor.",
  CSP_MISSING: "Sayfanın yükleyebileceği kodları sınırlayan CSP başlığı bulunamadı.",
};

export function RiskSummary({ result }: { result: BehaviorReport }) {
  const contributions = Object.entries(result.risk_contributions ?? {});
  const findings = result.analysis.findings;
  const checks = result.confidence_checks;
  const keys = Object.keys(checkLabels) as CoverageKey[];
  return (
    <section className="behavior-panel behavior-summary" aria-label="Analiz özeti">
      <div>
        <div className="behavior-overline">HTTP RİSKİ</div>
        {result.risk_score == null ? (
          <><strong>Değerlendirilemedi</strong><p>Puan hesaplamak için yeterli veri yok.</p></>
        ) : (
          <>
            <strong className="behavior-score">{result.risk_score} <small>/ 100</small></strong>
            <p>Puan yükseldikçe gözlenen HTTP riski artar. Bu puan bir güvenlik yüzdesi değildir.</p>
            {contributions.length > 0 && (
              <ul className="behavior-contributions" aria-label="Risk puanına katkılar">
                {contributions.map(([code, points]) => (
                  <li key={code}><b>+{points} puan</b>
                    <span>{riskReasons[code] ?? findings.find(item => item.code === code)?.title ?? code}</span>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </div>
      <div>
        <div className="behavior-overline">ÖLÇÜM GÜVENİ</div>
        {result.confidence_score == null ? (
          <p>{result.snapshot && !checks ? "Bu kayıtta güven puanı yok." : "Puan için yeterli HTTP gözlemi yok."}</p>
        ) : (
          <>
            <strong className="behavior-score">{result.confidence_score} <small>/ 100</small></strong>
            <p>Veri kapsamını gösterir. Kontrol edilen bir başlığın bulunmaması bu puanı düşürmez.</p>
            {checks && <details className="behavior-technical">
              <summary>{keys.filter(key => checks[key]).length} / {keys.length} kontrol tamamlandı</summary>
              {keys.map(key => <p key={key}>{checkLabels[key]} · {checks[key] ? "Tamam" : "Eksik"}</p>)}
            </details>}
          </>
        )}
      </div>
      <div>
        <div className="behavior-overline">VERİTABANI</div>
        <strong className={result.persistence_status === "saved" ? "saved" : ""}>
          {result.persistence_status ? storageLabels[result.persistence_status] : "Kayıt durumu bilinmiyor"}
        </strong>
        {result.persistence_status === "failed" && <p>Sonucu bu ekranda inceleyebilirsiniz. Geçmişte görünmeyebilir.</p>}
        {result.persistence_status === "conflict" && <p>Mevcut kayıt korundu.</p>}
      </div>
    </section>
  );
}
