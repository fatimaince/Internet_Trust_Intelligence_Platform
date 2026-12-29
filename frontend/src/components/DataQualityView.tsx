import { QUALITY_KEYS, qualityLabel } from "../lib/format.ts";

const QUALITY_HELP: Record<string, string> = {
  ips_received: "DNS yanıtından alınan toplam IP adresi sayısı.",
  ips_valid: "Biçimi ve türü kontrol edilerek analize alınan adresler.",
  ips_invalid: "Geçersiz biçimde olduğu için analiz dışında bırakılan adresler.",
  duplicates_removed: "Birden fazla kez gelen aynı adreslerden çıkarılan tekrarlar.",
  ips_non_global: "Genel internette doğrudan yönlendirilemeyen özel veya ayrılmış adresler.",
  asn_ok: "Ağ sağlayıcısı bilgisi başarıyla bulunan IP adresleri.",
  asn_not_found: "Kullanılan kaynakta ağ kaydı bulunamayan adresler.",
  asn_error: "Ağ sağlayıcısı sorgusu hata veren adresler.",
  asn_with_missing_fields: "Ağ kaydı bulunan ancak bazı açıklama alanları eksik adresler.",
  unique_asns: "Bulunan farklı ağ kuruluşu sayısı.",
  unique_prefixes: "Bulunan farklı IP ağ aralığı sayısı.",
  cleaning_issues: "Veri temizleme sırasında not edilen sorunların sayısı.",
};

export function DataQualityView({ data }: { data: Record<string, number> | null | undefined }) {
  if (!data) return null;
  const keys = QUALITY_KEYS.filter((key) => key in data);
  if (keys.length === 0) return null;

  return (
    <section className="data-quality-view" aria-label="Toplanan verinin kapsamı">
      <h3>Toplanan verinin kapsamı</h3>
      <p className="plain-intro">Bu sayılar sitenin risk düzeyini değil, analiz sırasında kaç ve ne tür kayıt elde edildiğini gösterir.</p>
      <dl className="facts friendly-quality-facts">
        {keys.map((key) => (
          <div key={key}>
            <dt>{qualityLabel(key)}</dt>
            <dd>{data[key]}</dd>
            <p>{QUALITY_HELP[key] ?? "Analiz sırasında kaydedilen veri kalitesi bilgisi."}</p>
          </div>
        ))}
      </dl>
    </section>
  );
}
