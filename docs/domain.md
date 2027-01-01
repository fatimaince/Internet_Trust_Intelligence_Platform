# Domain Analiz Modülü

## Akış
Toplama (`modules/domain/collector.py`) → temizleme (`cleaner.py`) → feature engineering
(`feature_engineering.py`) → kurallar (`analyzers/`) ve anomali (`anomaly/`) → evidence
(`evidence/`) → kayıt (`app/services/domain/`).

## Kaynaklar
RDAP, DNS, TLS ve Certificate Transparency paralel sorgulanır. Hepsi başarılıysa toplama
durumu `success`, bir kısmı başarılıysa `partial`, hiçbiri başarılı değilse `failed` olur.

## API (`/api/domain`, `X-API-Key` gerekli)
| Yöntem | Yol | Açıklama |
|---|---|---|
| POST | `/analyze` | `{"domain": "example.com"}`; analizi arka planda başlatır (202) |
| GET | `/analyses` | Geçmiş (`domain`, `limit`) |
| GET | `/analyses/{id}` | Durum ve skorlar (`include=breakdown`) |
| GET | `/analyses/{id}/findings` | Bulgular |
| GET | `/analyses/{id}/evidence` | Kanıtlar |
| GET | `/analyses/{id}/module-result` | Ortak sözleşme çıktısı |

## Skor
Risk 0–100 arasındadır (yüksek = riskli). Değerlendirilemezse skor boş kalır ve
`assessment_status` değeri `not_assessable` olur. Güven skoru kaynak kapsamından hesaplanır.
Kural ağırlıkları `modules/domain/scoring/config.py` dosyasındadır.

## Toplanan veri
RDAP, DNS, TLS verisi ve en fazla 20 CT sertifikası analizin `data_quality.collected`
alanında saklanır ve rapor ekranında gösterilir.

## Test
`cd backend && python -m pytest ../tests/domain`

## Bilinen eksikler
- Ham toplama verisi `collection_envelopes` tablosuna yazılmıyor.
- Gerçek domain ve Supabase ile doğrulama sonuçları henüz eklenmedi.
