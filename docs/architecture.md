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
- Skor aralığı ve eşikleri proje kararı olarak `docs/scoring.md` içinde belgelidir: Risk ve Confidence 0–100, birbirinden bağımsız.
- Authentication: `X-API-Key` (sabit zamanlı karşılaştırma, başarısız-kapalı). Ortak sistem JWT'ye geçerse yalnızca `require_api_key` bağımlılığı değişir.

## Durum
- Aşama 1 (kurulum): tamamlandı.
- Aşama 2 (veritabanı): migration'lar ve veri erişim katmanı yazıldı; gerçek Supabase üzerinde doğrulama kullanıcı tarafında yapılacak.
- Aşama 3 (IP/ASN veri toplama): DNS A/AAAA + Team Cymru DNS ASN toplama, yeniden deneme/hız sınırı/önbellek, veritabanına kaydetme yazıldı ve sahte taşıyıcıyla birim testlerden geçti. Gerçek ağ üzerinde doğrulama kullanıcı tarafında (`scripts.collect_domain`).
- Aşama 4 (veri temizleme): IP/ASN doğrulama, normalizasyon, yinelenen temizleme, eksik veri yönetimi, hata kaydı ve veri kalitesi özeti yazıldı; birim testlerden geçti. Detay: `docs/cleaning.md`.
- Aşama 5 (feature engineering): sürümlü (1.0) standart feature şeması; IP, ASN, ağ ve veri tutarlılığı özellikleri çıkarılıyor, `infrastructure_features` tablosuna yazılıyor. Detay: `docs/features.md` (şemadan üretilir).
- Aşama 6 (analiz algoritması): 19 açıklanabilir kural (sürüm 1.0), kural motoru, yapılandırılabilir eşik/severity; bulgular `findings` tablosuna yazılıyor. Detay: `docs/rules.md` (koddan üretilir). Anomali tespiti (geçmişle karşılaştırma, DNS değişimi) Aşama 7'dir.
- Aşama 7 (anomali tespiti): aynı domain'in önceki analiziyle (baseline) karşılaştırma; 10 anomali kuralı + `NO_BASELINE`, kurallar sürümü 1.1. Anomali bulguları yalnızca info/low, `category='anomaly'`, `is_anomaly=true`. Detay: `docs/rules.md`.
- Aşama 8 (skorlama): Risk Score (açıklanabilir katkılar, korelasyon grupları, azalan getirili birleşim) ve bağımsız Confidence Score (6 bileşen, tavanlar); skor modeli sürümü 1.0. Detay: `docs/scoring.md` (koddan üretilir).
- Aşama 9 (evidence): her bulgu için izlenebilir kanıt (kaynak, varlık, gözlem/toplama zamanı, minimum ham veri); kaynak kayıt defteri (`dns`, `team_cymru_dns`, `analysis_history`) ve kaynak kullanım özeti. Detay: `docs/evidence.md` (koddan üretilir).
- Aşama 10 (API): asenkron `POST /analyze` (202), durum yoklama, findings/evidence/network/module-result, tutarlı hata zarfı, kapasite ve yeniden kullanım koruması. İş mantığı framework'ten bağımsız servis katmanındadır (`analysis_service`, `read_service`). Detay: `docs/api.md`.
- Aşama 11 (frontend): React + TypeScript arayüzü (giriş, durum yoklama, skorlar, bulgular, kanıtlar, IP/ASN, ortak görünüm, geçmiş); API anahtarı Vite proxy ile sunucu tarafında eklenir. Detay: `docs/frontend.md`.
- Diğer aşamalar (entegrasyon/performans testleri, son dokümantasyon) henüz uygulanmadı.

Detay: `docs/data-sources.md`
