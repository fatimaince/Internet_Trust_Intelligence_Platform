# Veri Kaynakları ve Kullanım Koşulları

## DNS (`dns`)
Domain için A/AAAA kaydı; dnspython ile sistem veya `DNS_NAMESERVERS` ile belirtilen çözümleyici. DNS çözümleme yalnızca Infrastructure veri toplama bağımlılığıdır (Domain Analysis kapsamına girilmez).

## Team Cymru IP-to-ASN, DNS arayüzü (`team_cymru_dns`)
Kaynak sayfa: https://www.team-cymru.com/ip-asn-mapping (koşullar 2026-12-11 tarihinde kontrol edildi; kullanımdan önce güncel halini tekrar kontrol edin).

| Konu | Kaynağın belirttiği | Uygulamadaki karşılığı |
|---|---|---|
| Maliyet | Ücretsiz topluluk hizmeti | API anahtarı gerekmez |
| Hacim | Yoğun/tekrarlı sorgu için DNS arayüzü önerilir; whois'e çok sayıda tekil sorgu null-route edilir | Yalnızca DNS kullanılır (whois kullanılmaz) |
| Toplulaştırma | /24 ve /64 altı için ayrı sorgu gereksiz | Önbellek anahtarı = /24 (IPv4) veya /64 (IPv6) ağı |
| Veri tazeliği | BGP verisi 4 saatte bir yenilenir | Önbellek TTL'i en fazla 4 saat; "bulunamadı" sonucu 5 dk |
| Çoklu ASN | Aynı prefix için birden çok ASN normaldir (multihoming) | `origin_asns` tüm ASN'leri tutar; `asn` ilkidir; uyarı kaydı düşülür. **Risk kanıtı sayılmaz.** |
| Bogon | Bogon adresler için sızmış rotalar dönebilir | Global olmayan adresler sorgulanmaz (`not_found`) |
| Ülke kodu | Registry verisidir, **GeoIP değildir** | `country_code` "registry ülkesi" olarak etiketlenir; konum olarak sunulmaz |
| Prefix yok | NXDOMAIN döner | `lookup_status = not_found` |

Sorgu biçimleri: `d.c.b.a.origin.asn.cymru.com` (IPv4), 32 nibble ters sıralı `…origin6.asn.cymru.com` (IPv6), `AS<n>.asn.cymru.com` (AS açıklaması).
Ek koruma: sorgular arası minimum aralık (`CYMRU_MIN_INTERVAL_SECONDS`), zaman aşımı/SERVFAIL için üstel geri çekilmeli yeniden deneme, domain başına en fazla `MAX_IPS_PER_DOMAIN` IP.

**Önbellek notu (Aşama 6 düzeltmesi):** /24-/64 toplulaştırma önbelleği, önbellekteki prefix komşu IP'yi kapsamıyorsa (daha spesifik rota) kullanılmaz; o IP doğrudan sorgulanır.
