# Evidence ve Source Management

> Bu dosya `python -m scripts.generate_evidence_docs` ile üretilir; elle düzenlemeyin.

Her bulgu en az bir kanıta (evidence) bağlıdır. Kanıt şu soruları yanıtlar: **hangi kaynaktan** (`source`), **ne zaman**
(`observed_at`, `collected_at`), **hangi varlık için** (`entity`: IP, `AS<n>` veya domain), **ne gözlendi** (`description`, `raw`).

## Zaman alanları
- `observed_at`: kaynağa sorulduğu an. ASN verisi önbellekten geldiyse özgün sorgu zamanı korunur; baseline kanıtlarında önceki analizin zamanı.
- `collected_at`: kanıt kaydının oluşturulduğu an (analiz zamanı).

## Severity
Kanıt severity'si desteklediği bulgunun severity'sidir. Baseline (geçmiş) kanıtları bağlam olduğundan `info`'dur.

## Ham veri (`raw`) politikası
Yalnızca bulguyu doğrulamaya yetecek minimum veri saklanır: DNS cevabı, Team Cymru'nun ham TXT satırı ve sorgu adı, ayrıştırılmış alanlar.
Tüm yanıtlar veya tüm toplama sonucu saklanmaz. Bulgu başına en fazla 10 kanıt tutulur; fazlası tek bir "N ek kanıt gösterilmedi" kaydıyla
belirtilir. Metinler 300 karaktere kırpılır.

## Kaynaklar (`evidence_sources`)
| Kod | Ad | Kullanım şartları | Açıklama |
|---|---|---|---|
| `dns` | DNS Resolver | — | Domain için A/AAAA kayıtları (dnspython ile sistem/yapılandırılmış çözümleyici). |
| `team_cymru_dns` | Team Cymru IP-to-ASN (DNS) | https://www.team-cymru.com/ip-asn-mapping | IP -> BGP origin ASN/prefix/registry ve AS açıklaması. Ülke kodu registry verisidir, geolocation değildir. |
| `analysis_history` | Önceki analizler (iç kayıt) | — | Aynı domain'in daha önce kaydedilmiş analizleri. Veriler özgün olarak dns/team_cymru_dns kaynaklarından gelmiştir; bu kaynak yalnızca karşılaştırma (baseline) kanıtlarını işaretler. |

Kaynak kullanım özeti (`summarize_sources`): kaynak başına kanıt sayısı, farklı varlık sayısı, ilk ve son gözlem zamanı.

## Kanıt türleri
| Tür | İçerik |
|---|---|
| `domain_dns` | Alan adı düzeyinde DNS sonucu (durum, IPv4/IPv6 sayıları, toplama hataları) |
| `ip_dns` | İlgili IP'nin DNS kaydı (sorgu, tip, cevap, TTL, adres kategorisi) |
| `ip_asn` | IP'nin Team Cymru kaydı (sorgu adı, ham TXT satırı, ayrıştırılmış alanlar) |
| `asn` | ASN düzeyinde özet (IP sayısı, prefix'ler, registry, ham AS açıklama satırı) |
| `baseline` | Geçmiş karşılaştırma kanıtı (kaynak: analysis_history) |

## Kural → kanıt türleri
Her kural kodu için kanıt türü tanımlıdır; yeni kural eklenirken bu tablo da güncellenmelidir (bir test bunu zorunlu kılar).

| Kural | Kanıt türleri |
|---|---|
| `DNS_NXDOMAIN` | `domain_dns` |
| `DNS_NO_ADDRESSES` | `domain_dns` |
| `DNS_RESOLUTION_ERROR` | `domain_dns` |
| `ANALYSIS_TRUNCATED` | `domain_dns` |
| `ASN_LOOKUP_FAILED` | `ip_dns`, `ip_asn` |
| `ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP` | `ip_dns`, `ip_asn` |
| `INCOMPLETE_ASN_METADATA` | `ip_asn` |
| `INCONSISTENT_REGISTRY_METADATA` | `ip_asn` |
| `INFRA_PROFILE` | `domain_dns`, `asn` |
| `NO_IPV6` | `domain_dns` |
| `NO_IPV4` | `domain_dns` |
| `MULTIPLE_ASNS` | `asn` |
| `MULTI_ORIGIN_ASN` | `ip_asn` |
| `SHORT_DNS_TTL` | `ip_dns` |
| `RECENT_PREFIX_ALLOCATION` | `ip_asn` |
| `TRANSITION_OR_MAPPED_ADDRESS` | `ip_dns` |
| `NON_GLOBAL_IP_IN_PUBLIC_DNS` | `ip_dns` |
| `NON_PUBLIC_ASN_ORIGIN` | `ip_dns`, `ip_asn` |
| `IP_OUTSIDE_REPORTED_PREFIX` | `ip_dns`, `ip_asn` |
| `NO_BASELINE` | `baseline` |
| `DOMAIN_NO_LONGER_RESOLVES` | `baseline`, `domain_dns` |
| `ASN_SET_REPLACED` | `baseline`, `asn` |
| `ASN_SET_CHANGED` | `baseline`, `asn` |
| `IP_ASN_MAPPING_CHANGED` | `baseline`, `ip_asn` |
| `IP_ROTATION_SAME_NETWORK` | `baseline`, `ip_dns` |
| `IP_COUNT_CHANGE_LARGE` | `baseline`, `ip_dns` |
| `IP_FAMILY_CHANGED` | `baseline`, `ip_dns` |
| `TTL_SHARPLY_REDUCED` | `baseline`, `ip_dns` |
| `NON_GLOBAL_IP_NEWLY_APPEARED` | `baseline`, `ip_dns` |
| `FAST_FLUX_LIKE_PATTERN` | `baseline`, `asn` |
