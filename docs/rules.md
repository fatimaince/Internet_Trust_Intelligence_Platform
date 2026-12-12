# Infrastructure Analiz Kuralları (sürüm 1.0)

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
