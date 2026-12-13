# Veritabanı Şeması (Supabase / PostgreSQL)

| Tablo | Amaç |
|---|---|
| `evidence_sources` | Kaynak kayıt defteri (Source Management): kod, ad, kullanım şartları URL'si, API anahtarı gerekliliği |
| `analyses` | Bir domain için analiz çalıştırması; `status`, `risk_score`, `confidence_score` (ayrı kolonlar) |
| `ip_addresses` | DNS'ten gelen IP'ler (A→IPv4, AAAA→IPv6), TTL, kaynak, toplama zamanı |
| `asn_records` | IP başına ASN/AS adı/prefix/registry; `lookup_status` = ok / not_found / error |
| `infrastructure_features` | Analiz başına standart feature JSON'u + şema sürümü |
| `collection_errors` | Pipeline aşamalarındaki hatalar |
| `findings` | Bulgular: kod, başlık, gerekçe, severity, anomali bayrağı |
| `evidence` | Kanıtlar: kaynak, varlık, gözlem zamanı, açıklama, severity, ham veri (jsonb) |

## İlişkiler
```
analyses 1─N ip_addresses 1─N asn_records
analyses 1─1 infrastructure_features
analyses 1─N collection_errors
analyses 1─N findings 1─N evidence
evidence_sources 1─N (ip_addresses, asn_records, evidence)
```
`analyses` silinirse bağlı tüm kayıtlar `on delete cascade` ile silinir.

## Aşama 3 eklemeleri (migration 007–008)
- `asn_records.origin_asns bigint[]`: tüm origin ASN'ler (MOAS); `asn` birincil (ilk) olandır.
- `asn_records.allocated_on date`: registry tahsis tarihi.
- `evidence_sources`: `team_cymru_dns` kaydı (kullanım şartları URL'si ve limit notu ile).

## Aşama 4 eklemeleri (migration 009)
- `ip_addresses.address_category`, `ip_addresses.flags`
- `asn_records.asn_class`, `asn_records.flags`, `asn_records.missing_fields`
- `analyses.data_quality` (jsonb): ham veri kalitesi sayaçları (Confidence Score değildir)

## Aşama 6 eklemeleri (migration 010)
- `findings.category` (data_quality | characteristic | indicator | anomaly), `findings.details` (jsonb: etkilenen IP/ASN, dayanak feature'lar), `findings.rule_version`.

## Aşama 8 eklemeleri (migration 011)
- `analyses.confidence_level`, `analyses.assessment_status` (assessed | partial | not_assessable), `analyses.score_breakdown` (jsonb: risk katkıları + confidence bileşenleri).
- 0–100 aralık kısıtları ve `assessment_status` kısıtı.

## Aşama 9 eklemeleri (migration 012)
- `evidence_sources`: `analysis_history` kaynağı (baseline kanıtları için); `evidence(analysis_id, source_id)` indeksi.
- Kanıtlar `evidence` tablosunda `finding_id` ve `source_id` ile bağlanır; `observed_at` = kaynağa sorulduğu an, `collected_at` = analiz zamanı.

## Kararlar
- **Erişim:** RLS tüm tablolarda açık, `anon`/`authenticated` için politika ve yetki yok. Veriye yalnızca backend (service_role) erişir; frontend doğrudan Supabase'e bağlanmaz.
- **Skor:** `risk_score` ve `confidence_score` 0–100 aralığındadır (migration 011 kısıtları). `risk_score` NULL = değerlendirilemedi.
- **Eksik veri:** `asn_records.lookup_status` ile açıkça işaretlenir; güvenli/riskli sayılmaz.
- **Ülke kodu:** Registry kaynaklıdır, fiziksel konum olarak sunulmaz.
- **DNS değişimi (Aşama 7):** Aynı domain'in önceki analizlerindeki `ip_addresses` kayıtları `analyses.domain` üzerinden karşılaştırılır (indeksli).

## Migration sırası
`database/migrations/001 … 012`. Tek seferde yapıştırmak için `bash database/build_combined.sh` ile `all_migrations.sql` üretilir.
