-- 007: Team Cymru verisi için ek alanlar (Aşama 3)
alter table public.asn_records
  add column if not exists origin_asns bigint[],
  add column if not exists allocated_on date;

comment on column public.asn_records.asn is
  'Birincil origin ASN; birden fazla origin (MOAS/multihoming) varsa ilk eleman. Tümü origin_asns içindedir.';
comment on column public.asn_records.country_code is
  'Registry (RIR) kaydındaki ülke kodu. IP''nin fiziksel konumu DEĞİLDİR.';
