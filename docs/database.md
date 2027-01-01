# Veritabanı Şeması (Supabase / PostgreSQL)

## Tablolar

| Tablo | Amaç |
|---|---|
| `evidence_sources` | Kaynak kayıt defteri: kod, ad, kullanım şartları URL'si, API anahtarı gerekliliği ve rate-limit notu |
| `analyses` | Domain ve Infrastructure analiz kayıtları; durum, modül, risk ve confidence alanları |
| `ip_addresses` | Infrastructure DNS kayıtlarından gelen IPv4/IPv6 adresleri, TTL ve kaynak |
| `asn_records` | IP başına ASN, AS adı, prefix, registry, tahsis tarihi ve lookup durumu |
| `infrastructure_features` | Infrastructure analizine ait sürümlü feature JSON'u |
| `collection_errors` | Infrastructure pipeline aşamalarında oluşan hatalar |
| `collection_envelopes` | Infrastructure modülünün güvenli Common JSON Envelope snapshot'ları; assessment ve collection kimlikleriyle erişilir |
| `findings` | Domain ve Infrastructure modüllerinin bulguları: kod, başlık, gerekçe, severity, kategori ve ayrıntılar |
| `evidence` | Domain ve Infrastructure kanıtları: kaynak, bulgu, varlık, gözlem zamanı ve minimum ham veri |
| `behavior_results` | Behavior modülünün normalize edilmiş gözlemi, türetilmiş feature'ları, kural bulguları ve skor kaydı |
| `assessment_records` | Dört modülün ortak değerlendirmesine ait güvenli üst kayıt ve özet skor alanları |
| `assessment_module_runs` | Assessment başına her modülün durum, skor ve gerçek kayıt kimlikleri snapshot'ı |
| `reputation_results` | Reputation analizinin sürüm, skor, kaynak ve güvenli bulgu snapshot'ı |
| `assessment_reservations` | Çoklu worker hedef rezervasyonu, idempotency ve lease durumu |

## İlişkiler ve kimlikler

Domain ve Infrastructure kayıtları:

```
analyses 1─N ip_addresses 1─N asn_records
analyses 1─1 infrastructure_features
analyses 1─N collection_errors
assessment_records 1─N collection_envelopes (assessment_id üzerinden ilişkilendirme; foreign key zorunlu değildir)
analyses 1─N findings 1─N evidence
evidence_sources 1─N (ip_addresses, asn_records, evidence)
```

Behavior kayıtları `behavior_results` tablosunda tutulur. `analysis_id` Behavior'a özgü kayıt kimliğidir; `assessment_id` ortak değerlendirme kimliğidir; `collection_id` ise toplama çalışmasının kimliğidir. Bu üç kimlik birbirinden farklıdır. `collection_id` benzersizdir. `source_id`, `evidence_sources` tablosuna bağlanır. `behavior_results.assessment_id` ortak ilişkilendirme alanıdır; bu migration'da `analyses` tablosuna foreign key olarak tanımlanmamıştır.

`analyses` kaydı silinirse Infrastructure tablolarındaki `analysis_id` foreign key ilişkileri `on delete cascade` ile bağlı kayıtları siler. Behavior tablosu farklı bir saklama sözleşmesi kullanır.

## Migration geçmişi

### Migration 001–006: ortak temel ve Infrastructure

- `001_common_and_evidence_sources.sql`: ortak `set_updated_at()` fonksiyonu ve `evidence_sources` kaynak kayıt defteri.
- `002_analyses.sql`: analiz yaşam döngüsü; risk ve confidence ayrı kolonlardır.
- `003_infrastructure_data.sql`: IP, ASN, feature ve collection error tabloları.
- `004_findings_and_evidence.sql`: bulgular ve bunlara bağlı evidence kayıtları.
- `005_row_level_security.sql`: Infrastructure tablolarında RLS; `anon` ve `authenticated` erişimleri kapalı.
- `006_seed_evidence_sources.sql`: DNS resolver kaynağı.

### Migration 007–012: Infrastructure genişletmeleri

- `007–008`: ASN origin/prefix ve tahsis alanları, Team Cymru DNS kaynak kaydı.
- `009`: IP/ASN temizleme ve veri kalitesi alanları.
- `010`: Finding kategori, detay ve kural sürümü alanları.
- `011_scores.sql`: risk/confidence 0–100 kısıtları, `confidence_level`, `assessment_status` ve `score_breakdown`. `risk_score = NULL` değerlendirilemedi anlamına gelir; sıfır risk anlamına gelmez.
- `012_seed_history_source.sql`: `analysis_history` evidence kaynağı ve analiz/kaynak indeksi.

### Migration 013: Behavior sonuç deposu

`013_behavior_results.sql`:

- `behavior_results` tablosunu ekler.
- `analysis_id`, `assessment_id` ve `collection_id` ayrı kimliklerdir.
- Hedef, host, collection durumu, HTTP gözlemi, türetilmiş feature'lar, değerlendirilen kurallar ve bulgu snapshot'ı saklanır.
- Hassas URL parçalarının kaydedilmemesi için target/host alanları kısıtlanır; başarısız toplamada redacted hedef kullanılır.
- `analysis_id` primary key, `collection_id` unique'tir.
- Assessment ve host geçmişi sorguları için indeksler eklenir.
- RLS açılır ve `anon` / `authenticated` yetkileri kaldırılır.
- `http_observation` evidence kaynağı kaydedilir.

### Migration 014: Behavior risk alanları

`014_behavior_risk_fields.sql`:

- `behavior_results.risk_score` (`smallint`), `risk_contributions` (`jsonb`) ve `score_model_version` alanlarını nullable olarak ekler.
- Önce 013'ün uygulanmış olmasını zorunlu tutar.
- Eski kayıtların üç alanı NULL kalabilir.
- Model sürümü 1.0 için risk katkı kodlarını, toplam skor aralığını ve gözlem koşullarını veritabanında doğrular.
- Behavior risk skoru yalnızca başarılı ve gerekli HTTP gözlemleri mevcutsa puanlanabilir.

### Migration 015: analiz kayıtlarının modül izolasyonu

`015_analysis_module_isolation.sql`:

- Ortak `analyses` tablosuna nullable `module` alanı ekler.
- İzin verilen modüller: `domain`, `infrastructure`, `behavior`, `reputation`.
- Eski kayıtların modülü güvenilir biçimde çıkarılamadığı için `module IS NULL` kalmasına izin verir; eski kayıtları otomatik olarak bir modüle atamaz.
- Modül/domain/tarih ve modül/durum/tarih sorguları için indeksler ekler.
- Yeni Domain ve Infrastructure kayıtlarının servis katmanında modül belirtilerek oluşturulması gerekir.


### Migration 016: ortak assessment geçmişi

`016_assessment_history.sql`:

- `assessment_records` tablosunda ortak assessment kimliği, normalize edilmiş hostname, hedef türü, terminal durum, TrustSummary alanları ve zamanlar saklanır.
- `assessment_module_runs` tablosunda modül başına tek snapshot, yerel analysis/collection/finding/evidence kimlikleri, durumlar ve mevcut modül skorları saklanır.
- Ham URL yolu, query string, fragment, ham collector verisi, exception metni veya sağlayıcı payload'u ortak geçmişe yazılmaz.
- Assessment API'si parent/child snapshot'larını ve rezervasyonun tamamlanmasını `finalize_assessment_bundle` RPC'si içinde tek PostgreSQL transaction'ında yazar; yarım bundle bırakılmaz.
- Her iki tablo RLS ile korunur; `anon` ve `authenticated` erişimleri kapalıdır. Backend service-role kullanır.
- `GET /api/assessments?limit=20` son özetleri; `GET /api/assessments/{assessment_id}` tek assessment ayrıntısını döndürür. Limit 1–100 aralığındadır.
- Trust Engine v1 yalnızca dört modülün tamamı aynı assessment için `completed`, `success`, `sufficient` ve risk skoru mevcutsa hesaplanır. Eşit ağırlıklar 0.25'tir. Herhangi bir modül eksik/kısmi/başarısızsa `not_assessable` ve boş skor alanları saklanır. Confidence, ancak dört modülün tamamı açık confidence değeri sağlarsa hesaplanır.


### Migration 017: Reputation sonuç geçmişi

`017_reputation_results.sql`:

- Her Reputation analizi için ayrı `analysis_id`, ortak `assessment_id` ve `collection_id` saklanır.
- `target_host` alanında yalnızca doğrulanmış hostname/IP bulunur. URL yolu, query ve fragment kaydedilmez.
- Kural ve skor motoru sürümleri, collection durumu, kaynak adları, risk-confidence skorları ve güvenli bulgu özeti saklanır.
- Sağlayıcı ham yanıtları, API anahtarları, ham göstergeler ve ayrıntılı kanıt payload'ları bu tabloda tutulmaz.
- RLS aktiftir; `anon` ve `authenticated` erişimleri kapalıdır. Backend service-role ile yazar ve okur.
- `GET /api/reputation/history` ve `GET /api/reputation/analyses/{analysis_id}` geçmişi sunar.
- Kayıt hatası analiz skorunu düşürmez; response `persistence_status=failed` ile bunu açıkça bildirir.


### Migration 018: çoklu worker assessment admission

`018_assessment_admission.sql`:

- `assessment_reservations` tablosu hedef rezervasyonunu, isteğe bağlı idempotency anahtarını, hedef fingerprint'ini, durumunu ve lease zamanını saklar.
- `reserve_assessment_admission` transaction-scoped advisory lock altında aktif hedef, idempotency ve global kapasite kararını atomik verir.
- Aynı hedefte aynı anda yalnızca bir `running` rezervasyon olabilir. Kapasite sayımı da tüm worker/instance'lar için ortak veritabanından yapılır.
- Aynı idempotency anahtarı + aynı fingerprint tamamlanmış sonucu beş dakika içinde replay eder; farklı fingerprint 409 conflict olur.
- Rezervasyonlar 15 dakikalık lease ile açılır. Analiz devam ederken backend heartbeat'i her 4 dakikada bir `renew_assessment_admission` RPC'siyle lease'i uzatır; geçici DB hatalarında 30 saniyede yeniden dener. Lease sahibi artık aktif değilse rezervasyon yenilenmez ve final kayıt reddedilir.
- Lease yenileme RPC'si yalnızca halen aktif ve süresi dolmamış rezervasyonu uzatabilir; süresi dolmuş bir rezervasyon yeniden canlandırılamaz.
- `finalize_assessment_bundle`, assessment snapshot'ını ve rezervasyonun `completed` durumunu aynı PostgreSQL transaction'ında yazar.
- API artık process-local `_active` / `_recent` kilitlerine dayanmaz. Yalnızca hedef hostname ve SHA-256 fingerprint saklanır; ham URL path/query/fragment saklanmaz.


### Migration 019: Infrastructure collection envelope deposu

`019_infrastructure_collection_envelopes.sql`:

- Infrastructure modülünün Common JSON Envelope v1.0 kayıtlarını yerel JSON dosyası yerine PostgreSQL'de saklar.
- `collection_id` primary key'dir; `assessment_id`, normalize edilmiş `target_host`, kaynaklar, toplama zamanı, toplama durumu ve güvenli `raw_data` alanları tutulur.
- Yalnızca Infrastructure modülüne ait kayıtlar kabul edilir. Hedef alanında URL yolu, query, fragment veya kullanıcı bilgisi bulunamaz.
- `raw_data` yalnızca IP, ASN, organizasyon, ülke, ağ prefix'i ve hosting provider alanlarını kabul eder. Bilinmeyen alanlar repository doğrulaması ve DB constraint ile reddedilir.
- Envelope hata metinleri veya sağlayıcı ham payload'ları bu tabloda tutulmaz.
- RLS aktiftir; `anon` ve `authenticated` erişimleri kaldırılır. Backend service-role yalnızca select/insert yetkisine sahiptir.
- Infrastructure pipeline kayıtları repository üzerinden ekler; shared execution aynı collection ID'leriyle repository üzerinden okur. Bu API akışında yerel `backend/data/infrastructure` dosya bağımlılığı kalmaz.
- Migration bundle ve PostgreSQL smoke testi 019'u da kapsar.

## Ortak kararlar

- **Erişim:** Backend, Supabase service-role anahtarıyla veri erişimi yapar. Tarayıcıdan doğrudan Supabase erişimi kapalıdır. RLS ve yetki iptalleri migration'larda uygulanır.
- **Modül izolasyonu:** Yeni analiz kayıtlarında `analyses.module` doldurulur. Eski `NULL` kayıtlar belirsiz kabul edilir ve bir modülün geçmişine otomatik dahil edilmemelidir.
- **Skor:** Infrastructure `risk_score` ve `confidence_score` 0–100 aralığında ve birbirinden bağımsızdır. NULL risk skoru değerlendirilemedi demektir.
- **Eksik veri:** ASN `lookup_status` değerleri `ok`, `not_found`, `error` olarak ayrılır; eksik veri güvenli/riskli kabul edilmez.
- **Ülke kodu:** ASN registry ülke kodu fiziksel IP konumu değildir.
- **DNS değişimi:** Infrastructure baseline, aynı domain'in önceki analiz kayıtlarındaki IP bilgileri üzerinden karşılaştırılır.
- **Evidence:** Evidence kaydı kaynak ve bulgu ilişkilerini korur; `observed_at` kaynağın gözlem zamanı, `collected_at` kaydın oluşturulma zamanıdır.
- **Kimlikler:** Ortak assessment ID, modülün yerel analysis ID'si ve collection ID'si birbirinin yerine kullanılmaz.

## Migration sırası ve birleştirme

Güncel migration sırası `database/migrations/001 … 019` şeklindedir. `database/build_combined.sh`, `migrations/*.sql` dosyalarını dosya adına göre sıralı biçimde `database/all_migrations.sql` içinde birleştirir.

Migration'ları canlı Supabase'e uygulamadan önce mevcut veritabanındaki uygulanmış migration'lar kontrol edilmelidir. Birleştirilmiş SQL dosyasını tekrar çalıştırmak, her migration'ın idempotent olduğu varsayımına dayanarak yapılmamalıdır.
