# Mimari

## Katmanlar
`collectors` (DNS + ASN verisi toplama) → `cleaners` (doğrulama/normalizasyon) → `features` (standart feature şeması)
→ `analyzers` (kural tabanlı bulgular) → `anomaly` (olağandışı durumlar) → `scoring` (Risk Score + Confidence Score)
→ `evidence` (kaynak/zaman izlenebilirliği) → `api` (FastAPI REST) → `frontend` (React + TypeScript).

## Temel kararlar
- **Risk Score ≠ Confidence Score.** Risk: altyapının risk düzeyi. Confidence: sonucun güvenilirliği (veri bütünlüğü, kaynak sayısı).
- Eksik veri otomatik olarak güvenli/riskli sayılmaz; confidence'ı düşürür.
- Hosting/CDN kullanımı tek başına risk kanıtı değildir. IP geolocation kesin konum olarak sunulmaz.
- Her bulgu en az bir `EvidenceItem` ile ilişkilidir (kaynak, varlık, gözlem zamanı).
- Diğer modüllerle entegrasyon `backend/app/schemas/integration.py` içindeki `ModuleResult` sözleşmesiyle yapılır (taslak).
- DNS çözümleme yalnızca veri toplama bağımlılığıdır; Domain Analysis sorumlulukları üstlenilmez.
- Skor aralığı ve eşikleri Aşama 8'de proje kararı olarak belgelenecektir (şimdilik belirlenmedi).
- Authentication: Aşama 10'da API anahtarı ile başlanacak; Supabase Auth gerekirse eklenecek.

## Durum
- Aşama 1 (kurulum): tamamlandı.
- Aşama 2 (veritabanı): migration'lar ve veri erişim katmanı yazıldı; gerçek Supabase üzerinde doğrulama kullanıcı tarafında yapılacak.
- Aşama 3 (IP/ASN veri toplama): DNS A/AAAA + Team Cymru DNS ASN toplama, yeniden deneme/hız sınırı/önbellek, veritabanına kaydetme yazıldı ve sahte taşıyıcıyla birim testlerden geçti. Gerçek ağ üzerinde doğrulama kullanıcı tarafında (`scripts.collect_domain`).
- Aşama 4 (veri temizleme): IP/ASN doğrulama, normalizasyon, yinelenen temizleme, eksik veri yönetimi, hata kaydı ve veri kalitesi özeti yazıldı; birim testlerden geçti. Detay: `docs/cleaning.md`.
- Aşama 5 (feature engineering): sürümlü (1.0) standart feature şeması; IP, ASN, ağ ve veri tutarlılığı özellikleri çıkarılıyor, `infrastructure_features` tablosuna yazılıyor. Detay: `docs/features.md` (şemadan üretilir).
- Diğer aşamalar henüz uygulanmadı.

Detay: `docs/data-sources.md`
