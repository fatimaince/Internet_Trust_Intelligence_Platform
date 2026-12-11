-- 009: Veri temizleme (Aşama 4) alanları
alter table public.ip_addresses
  add column if not exists address_category text,   -- global | private | loopback | link_local | multicast | ...
  add column if not exists flags text[];            -- ör. ipv4_mapped, transition_6to4

alter table public.asn_records
  add column if not exists asn_class text,          -- public | private | documentation | reserved | as_trans
  add column if not exists flags text[],            -- ör. multiple_origin_asns, ip_outside_prefix
  add column if not exists missing_fields text[];   -- eksik kalan alanlar (eksik veri güvenli/riskli sayılmaz)

alter table public.analyses
  add column if not exists data_quality jsonb;      -- ham veri kalitesi sayaçları (Confidence Score DEĞİLDİR)

comment on column public.ip_addresses.address_category is
  'Tanımlayıcı adres sınıfı; tek başına risk kanıtı değildir.';
