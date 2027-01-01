// Keep the API rationale available in the technical details.
export const findingText = new Map<string, [string, string]>([
  ["REP_MULTIPLE_MALICIOUS", ["Birden fazla kaynak zararlı olarak işaretledi", "Birden çok sağlayıcı aynı hedef için zararlı kararı bildirdi."]],
  ["REP_MALICIOUS_VERDICT", ["Zararlı kaynak kararı", "Bir sağlayıcı hedefi zararlı olarak işaretledi."]],
  ["REP_SUSPICIOUS_VERDICT", ["Şüpheli kaynak kararı", "En az bir kaynak şüpheli etkinlik bildirdi."]],
  ["REP_BLACKLIST_MATCH", ["Kara liste eşleşmesi", "Hedef bir engelleme kaydında yer alıyor."]],
  ["REP_PHISHING_DETECTED", ["Oltalama göstergesi", "Hedefle ilişkili kimlik avı göstergeleri bulundu."]],
  ["REP_MALWARE_DETECTED", ["Zararlı yazılım göstergesi", "Hedefle ilişkili zararlı yazılım kayıtları bulundu."]],
  ["REP_VERDICT_CONFLICT", ["Kaynaklar farklı kararlar bildirdi", "Aynı hedef için hem zararlı hem zararsız kararı var."]],
  ["REP_INSUFFICIENT_DATA", ["Yetersiz veri", "Güvenilir bir değerlendirme için yeterli bilgi alınamadı."]],
  ["REP_PARTIAL_COLLECTION", ["Eksik kaynak verisi", "Bazı sağlayıcılardan sonuç alınamadı."]],
  ["REP_NO_BASELINE", ["Karşılaştırma verisi yok", "Uygun bir geçmiş kayıt bulunamadı."]],
  ["REP_NEW_MALICIOUS_VERDICT", ["Yeni zararlı kararı", "Önceki gözleme göre yeni bir zararlı kararı var."]],
  ["REP_MALICIOUS_RATIO_SPIKE", ["Zararlı karar oranında artış", "Zararlı kararı veren kaynakların oranı arttı."]],
  ["REP_NEW_VERDICT_CONFLICT", ["Yeni karar çelişkisi", "Önceki gözlemde bulunmayan bir karar çelişkisi saptandı."]],
  ["REP_NEW_BLACKLIST_MATCH", ["Yeni kara liste eşleşmesi", "Önceki gözleme göre yeni bir engelleme kaydı var."]],
  ["REP_NEW_PHISHING_INDICATOR", ["Yeni oltalama göstergesi", "Önceki gözleme göre yeni kimlik avı verisi var."]],
  ["REP_NEW_MALWARE_INDICATOR", ["Yeni zararlı yazılım göstergesi", "Önceki gözleme göre yeni zararlı yazılım verisi var."]],
]);
