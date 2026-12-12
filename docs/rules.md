# Infrastructure Analiz Kuralları (sürüm 1.1)

> Bu dosya `python -m scripts.generate_rule_docs` ile kural kaydından üretilir; elle düzenlemeyin.

## Severity felsefesi (proje kararı, Aşama 8'de skorla birlikte gözden geçirilecek)
- Geçerli düzeyler: info, low, medium, high, critical.
- Veri eksikliği ve tek başına belirsiz durumlar **info** düzeyindedir. Eksik veri güvenli ya da riskli sayılmaz.
- Yalnızca açık tutarsızlıklar **low** olur. Varsayılan kural setinde low üstü severity yoktur: tek bir altyapı sinyali
  yüksek risk kanıtı değildir; yükseltme, birden çok bağımsız kanıtın birleşimiyle (Aşama 7-8) yapılır.
- Hosting/CDN kullanımı, IP geolocation ve registry ülkesi risk kanıtı olarak kullanılmaz.
- Eşikler ve severity değerleri `AnalyzerConfig` ile kod değiştirmeden ayarlanabilir.

## Kategoriler
`data_quality` (veri kullanılabilirliği/bütünlüğü), `characteristic` (nötr altyapı özelliği),
`indicator` (açık tutarsızlık; düşük düzey), `anomaly` (Aşama 7).

## Kurallar
| Kod | Kategori | Varsayılan severity | Koşul | Başlık |
|---|---|---|---|---|
| `DNS_NXDOMAIN` | data_quality | info | dns_status = nxdomain | Alan adı DNS'te bulunamadı |
| `DNS_NO_ADDRESSES` | data_quality | info | dns_status = no_addresses | A/AAAA kaydı yok |
| `DNS_RESOLUTION_ERROR` | data_quality | info | dns_status = error | DNS çözümleme hatası |
| `ANALYSIS_TRUNCATED` | data_quality | info | ip_limit_exceeded sorunu var | IP listesi sınırlandırıldı |
| `ASN_LOOKUP_FAILED` | data_quality | info | Herhangi bir IP için lookup_status = error | ASN sorgusu tamamlanamadı |
| `ASN_NOT_ANNOUNCED_FOR_GLOBAL_IP` | indicator | low | Global kategorideki IP için lookup_status = not_found | Global IP için BGP kaydı bulunamadı |
| `INCOMPLETE_ASN_METADATA` | data_quality | info | Başarılı kayıtta eksik alan var | ASN metadatası eksik |
| `INCONSISTENT_REGISTRY_METADATA` | data_quality | info | Bilinmeyen registry veya gelecek tarihli tahsis | Registry metadatası tutarsız |
| `INFRA_PROFILE` | characteristic | info | En az bir başarılı ASN kaydı | Altyapı özeti |
| `NO_IPV6` | characteristic | info | IPv4 var, IPv6 yok | IPv6 kaydı yok |
| `NO_IPV4` | characteristic | info | IPv6 var, IPv4 yok | IPv4 kaydı yok |
| `MULTIPLE_ASNS` | characteristic | info | Benzersiz ASN sayısı ≥ multiple_asn_threshold | Birden fazla ASN'e dağılmış |
| `MULTI_ORIGIN_ASN` | characteristic | info | origin_asns > 1 olan kayıt var | Prefix birden fazla origin ASN'den duyuruluyor |
| `SHORT_DNS_TTL` | characteristic | info | En büyük TTL ≤ short_ttl_seconds | Kısa DNS TTL |
| `RECENT_PREFIX_ALLOCATION` | characteristic | info | En genç tahsis yaşı < recent_allocation_days | Yakın tarihli prefix tahsisi |
| `TRANSITION_OR_MAPPED_ADDRESS` | characteristic | info | 6to4/Teredo/NAT64 veya IPv4-mapped adres var | Geçiş/IPv4-mapped IPv6 adresi |
| `NON_GLOBAL_IP_IN_PUBLIC_DNS` | indicator | low | Özel/loopback/link-local/CGNAT/dokümantasyon/ayrılmış vb. adres | Yönlendirilemeyen IP adresi DNS'te |
| `NON_PUBLIC_ASN_ORIGIN` | indicator | low | asn_class ≠ public | Genel olmayan ASN'den duyuru |
| `IP_OUTSIDE_REPORTED_PREFIX` | indicator | low | Kaynak prefix'i IP'yi kapsamıyor | IP bildirilen prefix dışında |

## Anomali kuralları (geçmiş karşılaştırması)
Aynı domain'in önceki, tamamlanmış ve DNS'i çözülmüş analiziyle (baseline) karşılaştırır. İlkeler:
- Her değişim saldırı değildir (CDN/hosting geçişi, yük dengeleme, DNS yönetimi, çözümleyici farkı yaygındır); anomali bulguları
  yalnızca info/low düzeydedir ve gerekçelerinde meşru açıklamalar yer alır.
- Baseline yoksa veya `max_baseline_age_days` (90 gün) sınırından eskiyse anomali iddia edilmez; yalnızca `NO_BASELINE` (info) üretilir.
- Mevcut analizde veri yoksa (DNS hatası) yapay "her şey kayboldu" değişimi üretilmez; DNS hatası olan analizler baseline olarak kullanılmaz.
- Her bulgu baseline analiz kimliğini, gözlem zamanını ve iki gözlem arasındaki süreyi (`elapsed_hours`) taşır.
- Eşikler (`flux_*`, `ip_count_change_*`, `ttl_drop_*`) `AnalyzerConfig` ile ayarlanır.

| Kod | Kategori | Varsayılan severity | Anomali mi | Koşul | Başlık |
|---|---|---|---|---|---|
| `NO_BASELINE` | data_quality | info | hayır | Kullanılabilir önceki analiz yok/çok eski | Karşılaştırma için baseline yok |
| `DOMAIN_NO_LONGER_RESOLVES` | anomaly | info | evet | Baseline'da çözülüyordu, şimdi NXDOMAIN | Alan adı artık çözülmüyor |
| `ASN_SET_REPLACED` | anomaly | low | evet | Önceki ve şimdiki ASN kümeleri ayrık (ortak ASN yok) | ASN kümesi tamamen değişti |
| `ASN_SET_CHANGED` | anomaly | info | evet | ASN kümeleri farklı ama ortak ASN var | ASN kümesi kısmen değişti |
| `IP_ASN_MAPPING_CHANGED` | anomaly | low | evet | Her iki analizde de görülen IP'nin ASN'i değişti | Aynı IP farklı ASN'e eşleşti |
| `IP_ROTATION_SAME_NETWORK` | characteristic | info | hayır | IP'lerin tamamı değişti, ASN kümesi aynı | IP rotasyonu (aynı ağ) |
| `IP_COUNT_CHANGE_LARGE` | anomaly | info | evet | Değişim oranı ≥ ip_count_change_factor ve fark ≥ ip_count_change_min_diff | IP sayısı belirgin değişti |
| `IP_FAMILY_CHANGED` | anomaly | info | evet | has_ipv4 veya has_ipv6 değişti | IPv4/IPv6 desteği değişti |
| `TTL_SHARPLY_REDUCED` | anomaly | info | evet | Önceki en küçük TTL ≥ ttl_drop_from_seconds ve şimdiki en büyük TTL ≤ ttl_drop_to_seconds | TTL belirgin düştü |
| `NON_GLOBAL_IP_NEWLY_APPEARED` | anomaly | low | evet | Baseline'da yoktu, şimdi var (özel/loopback/...) | Yönlendirilemeyen IP yeni görüldü |
| `FAST_FLUX_LIKE_PATTERN` | anomaly | low | evet | Pencerede çok IP + çok ASN + düşük ardışık benzerlik + kısa TTL (≥ flux_min_snapshots gözlem) | Fast-flux benzeri örüntü |
