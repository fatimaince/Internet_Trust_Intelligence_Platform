# Infrastructure Feature Şeması (sürüm 1.0)

> Bu dosya `python -m scripts.generate_feature_docs` ile şemadan üretilir; elle düzenlemeyin.

**İlkeler:** Yalnızca gözlemlenen özellikler; sağlayıcı türü (CDN/hosting) etiketi yok. Hesaplanamayan özellik `null`'dır (0 değildir); eksik veri ne güvenli ne riskli sayılır. `registry_country_*` alanları registry kaydıdır, IP'nin fiziksel konumu değildir. Özellikler tek başına risk kanıtı değildir; yorumlama Aşama 6–8'dedir.

## IP özellikleri (`ip.*`)

| Özellik | Tür | Null olabilir | Açıklama |
|---|---|---|---|
| `ip.count_total` | int | hayır | Temizlenmiş benzersiz IP sayısı |
| `ip.count_v4` | int | hayır | IPv4 adres sayısı |
| `ip.count_v6` | int | hayır | IPv6 adres sayısı |
| `ip.has_ipv4` | bool | hayır | En az bir IPv4 var mı |
| `ip.has_ipv6` | bool | hayır | En az bir IPv6 var mı |
| `ip.is_dual_stack` | bool | hayır | Hem IPv4 hem IPv6 var mı |
| `ip.count_global` | int | hayır | Kategorisi 'global' olan IP sayısı |
| `ip.count_non_global` | int | hayır | Global olmayan (özel, loopback, geçiş vb.) IP sayısı |
| `ip.non_global_ratio` | float | evet | count_non_global / count_total (IP yoksa None) |
| `ip.category_counts` | dict | hayır | Adres kategorisine göre IP sayıları |
| `ip.ttl_known_count` | int | hayır | TTL değeri bilinen IP sayısı |
| `ip.ttl_min` | int | evet | En küçük TTL (sn) |
| `ip.ttl_max` | int | evet | En büyük TTL (sn) |
| `ip.ttl_mean` | float | evet | Ortalama TTL (sn) |
| `ip.ttl_distinct_count` | int | evet | Farklı TTL değeri sayısı |
| `ip.unique_slash24_count` | int | hayır | Benzersiz IPv4 /24 ağ sayısı |
| `ip.unique_slash64_count` | int | hayır | Benzersiz IPv6 /64 ağ sayısı |
| `ip.ipv4_mapped_count` | int | hayır | IPv4-mapped IPv6 adresi sayısı |
| `ip.transition_address_count` | int | hayır | 6to4/Teredo/NAT64 geçiş adresi sayısı |

## ASN özellikleri (`asn.*`)

| Özellik | Tür | Null olabilir | Açıklama |
|---|---|---|---|
| `asn.lookup_ok_count` | int | hayır | ASN sorgusu başarılı olan IP sayısı |
| `asn.lookup_not_found_count` | int | hayır | ASN bulunamayan/sorgulanmayan IP sayısı |
| `asn.lookup_error_count` | int | hayır | ASN sorgusu hata veren IP sayısı |
| `asn.lookup_global_ok_ratio` | float | evet | Global IP'ler içinde ASN sorgusu başarılı olanların oranı (global IP yoksa None) |
| `asn.unique_asn_count` | int | hayır | Benzersiz origin ASN sayısı |
| `asn.unique_prefix_count` | int | hayır | Benzersiz BGP prefix sayısı |
| `asn.primary_asn` | int | evet | En çok IP'ye sahip origin ASN (eşitlikte küçük ASN) |
| `asn.asn_ip_counts` | dict | hayır | ASN -> IP sayısı (anahtarlar metin) |
| `asn.multi_origin_ip_count` | int | hayır | Birden fazla origin ASN'li IP sayısı (multihoming olabilir) |
| `asn.asn_class_counts` | dict | hayır | ASN sınıfına (public/private/...) göre kayıt sayıları |
| `asn.has_non_public_asn` | bool | hayır | public olmayan (private/documentation/reserved/as_trans) ASN var mı |
| `asn.registries` | list | hayır | Görülen registry'ler (sıralı) |
| `asn.registry_distinct_count` | int | hayır | Farklı registry sayısı |
| `asn.registry_country_codes` | list | hayır | Registry kayıtlarındaki ülke kodları (konum DEĞİL; sıralı) |
| `asn.registry_country_distinct_count` | int | hayır | Farklı registry ülke kodu sayısı |
| `asn.as_names` | list | hayır | Benzersiz AS adları (sıralı) |
| `asn.prefix_allocation_age_days_min` | int | evet | En genç prefix tahsisinin gözlem tarihindeki yaşı (gün); gelecek tarihliler hariç |
| `asn.prefix_allocation_age_days_max` | int | evet | En eski prefix tahsisinin yaşı (gün) |
| `asn.prefix_v4_len_min` | int | evet | IPv4 BGP prefix uzunluğu, en küçük |
| `asn.prefix_v4_len_max` | int | evet | IPv4 BGP prefix uzunluğu, en büyük (en spesifik) |
| `asn.prefix_v6_len_min` | int | evet | IPv6 BGP prefix uzunluğu, en küçük |
| `asn.prefix_v6_len_max` | int | evet | IPv6 BGP prefix uzunluğu, en büyük (en spesifik) |

## Ağ ve sağlayıcı özellikleri (`network.*`)

| Özellik | Tür | Null olabilir | Açıklama |
|---|---|---|---|
| `network.single_asn` | bool | evet | Tüm başarılı kayıtlar tek ASN'de mi (başarılı kayıt yoksa None) |
| `network.single_prefix` | bool | evet | Tüm başarılı kayıtlar tek prefix'te mi |
| `network.spans_multiple_asns` | bool | evet | Birden fazla ASN'e yayılıyor mu |
| `network.spans_multiple_registries` | bool | evet | Birden fazla registry'ye yayılıyor mu |
| `network.ips_per_prefix_max` | int | evet | Aynı prefix'teki en yüksek IP sayısı |
| `network.asn_diversity_ratio` | float | evet | benzersiz ASN / başarılı kayıt sayısı |

## Veri tutarlılığı özellikleri (`consistency.*`)

| Özellik | Tür | Null olabilir | Açıklama |
|---|---|---|---|
| `consistency.dns_resolved` | bool | hayır | DNS adres döndürdü mü (dns_status == 'resolved') |
| `consistency.asn_records_missing_fields_count` | int | hayır | Eksik alanı olan ASN kaydı sayısı |
| `consistency.missing_field_ratio` | float | evet | Eksik alanlı kayıt / ASN kaydı (kayıt yoksa None) |
| `consistency.missing_field_counts` | dict | hayır | Alan adına göre eksik sayıları |
| `consistency.asn_missing_record_count` | int | hayır | ASN kaydı hiç olmayan IP sayısı |
| `consistency.all_ips_have_asn_record` | bool | evet | Her IP için ASN kaydı var mı (IP yoksa None) |
| `consistency.ip_outside_prefix_count` | int | hayır | IP'si bildirilen prefix dışında kalan kayıt sayısı |
| `consistency.unknown_registry_count` | int | hayır | Bilinmeyen registry değerli kayıt sayısı |
| `consistency.allocation_in_future_count` | int | hayır | Tahsis tarihi gelecekte olan kayıt sayısı |
| `consistency.invalid_ip_count` | int | hayır | Temizlemede atılan geçersiz IP sayısı |
| `consistency.duplicates_removed_count` | int | hayır | Temizlemede kaldırılan yinelenen IP sayısı |
| `consistency.collection_issue_count` | int | hayır | Toplama aşaması sorun sayısı |
| `consistency.cleaning_issue_count` | int | hayır | Temizleme aşaması sorun sayısı |
| `consistency.issue_counts` | dict | hayır | Sorun türüne göre sayılar |
