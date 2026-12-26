-- 008: ASN veri kaynağı kaydı (kullanım koşulları kontrol edildi: team-cymru.com/ip-asn-mapping)
insert into public.evidence_sources (code, name, description, base_url, terms_url, requires_api_key, rate_limit_note)
values (
  'team_cymru_dns',
  'Team Cymru IP-to-ASN (DNS)',
  'IP -> BGP origin ASN/prefix/registry (origin.asn.cymru.com, origin6.asn.cymru.com) ve AS açıklaması (asn.cymru.com). Ülke kodu registry verisidir, geolocation değildir.',
  'origin.asn.cymru.com',
  'https://www.team-cymru.com/ip-asn-mapping',
  false,
  'Ücretsiz topluluk hizmeti; yoğun kullanımda DNS arayüzü, /24 ve /64 toplulaştırma önerilir. Veri 4 saatte bir yenilenir.'
)
on conflict (code) do nothing;
