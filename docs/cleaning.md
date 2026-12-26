# Veri Temizleme Kuralları (Aşama 4)

Akış: `CollectionResult` (ham) → `clean_collection()` → `CleanedCollection` → veritabanı.
Veritabanına yalnızca temizlenmiş veri yazılır. Atılan/düzeltilen her değer `collection_errors` tablosuna `stage='cleaning'` ile, ilgili varlık ve açıklamayla kaydedilir.

## IP kuralları
| Kural | Davranış |
|---|---|
| Geçersiz IP (`999.1.1.1`, `01.2.3.4`, metin değil) | Atılır, `invalid_ip` kaydı |
| Kayıt tipi–adres ailesi uyuşmazlığı (A içinde IPv6 vb.) | Atılır, `address_family_mismatch` |
| Biçim | Kanonik (sıkıştırılmış) biçime çevrilir; IPv6 zone id (`%eth0`) atılır ve bayraklanır |
| Yinelenen | Tekilleştirilir; TTL'lerin en küçüğü tutulur |
| Sıralama | Önce IPv4, sonra IPv6, adres sırasıyla (DNS round-robin'den bağımsız, tekrarlanabilir) |
| Kategori | `global, private, loopback, link_local, multicast, carrier_grade_nat, documentation, benchmarking, unspecified, reserved, transition` |
| Bayraklar | `ipv4_mapped`, `transition_6to4/teredo/nat64`, `zone_id_stripped` |

Kategori ve bayraklar **tanımlayıcıdır, risk kanıtı değildir**. (Örn. özel bir adresin genel DNS'te görünmesi Aşama 6-7'de bağlamıyla ele alınır.)

## ASN kuralları
| Kural | Davranış |
|---|---|
| ASN aralığı 0–4294967295, tamsayı | Geçersiz değer atılır (`invalid_asn`); hiç geçerli ASN kalmazsa durum `error` |
| `asn` ∈ `origin_asns` | Değilse ilk origin kullanılır (`asn_origin_inconsistent`) |
| ASN sınıfı | `public, private, documentation, reserved, as_trans` (RFC 6996, 5398, IANA); public dışı bayraklanır |
| Çoklu origin | `multiple_origin_asns` bayrağı (multihoming normal olabilir; risk sayılmaz) |
| Prefix | Doğrulanır; IP ailesiyle uyuşmazsa atılır; IP prefix içinde değilse bayraklanır (`ip_outside_prefix`) |
| Ülke kodu | 2 harf, büyük harf; aksi hâlde `None`. **Registry ülkesidir, konum değildir** |
| Registry | Küçük harf; `ripe`→`ripencc`; bilinmeyen → `unknown_registry` bayrağı |
| Tahsis tarihi | ISO tarih; geçersizse `None`; gelecekteki tarih bayraklanır |
| Metinler | Kontrol karakterleri temizlenir, boşluklar sadeleştirilir, 255 karaktere kırpılır |
| Yinelenen ASN kaydı | Aynı IP için en iyi durum (ok > not_found > error), eşitse en yeni tutulur |
| Yetim/eksik kayıt | Temiz IP'si olmayan ASN kaydı atılır (`asn_record_orphan`); ASN kaydı olmayan IP için kayıt **uydurulmaz** (`asn_record_missing`) |

## Eksik veri
Eksik alan `None` kalır ve `missing_fields` listesine yazılır (ok durumunda: `as_name, country_code, registry, bgp_prefix, allocated_on`; ok değilse: `asn`). Eksik veri **ne güvenli ne riskli** sayılır; yalnızca veri kalitesini yansıtır.

## Veri kalitesi özeti (`analyses.data_quality`)
IP/ASN sayaçları (alınan, geçerli, geçersiz, yinelenen, non-global, ok/not_found/error, eksik alanlı kayıt, tekil ASN/prefix). Bu sayaçlar **Confidence Score değildir**; Confidence ileride (Aşama 8) ayrı bir modelle, bu sayaçları girdi olarak kullanarak hesaplanacaktır.
