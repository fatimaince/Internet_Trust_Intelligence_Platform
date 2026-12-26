-- 003: IP, ASN, feature ve hata kayıtları

-- DNS'ten alınan IP adresleri (A -> IPv4, AAAA -> IPv6)
create table if not exists public.ip_addresses (
  id            uuid primary key default gen_random_uuid(),
  analysis_id   uuid not null references public.analyses(id) on delete cascade,
  ip_address    inet not null,
  ip_version    smallint not null,
  record_type   text not null,
  ttl           integer,
  source_id     uuid references public.evidence_sources(id),
  collected_at  timestamptz not null default now(),
  constraint ip_addresses_version_valid check (ip_version in (4, 6)),
  constraint ip_addresses_record_type_valid check (record_type in ('A', 'AAAA')),
  constraint ip_addresses_ttl_valid check (ttl is null or ttl >= 0),
  constraint ip_addresses_unique_per_analysis unique (analysis_id, ip_address)
);
create index if not exists idx_ip_addresses_analysis on public.ip_addresses (analysis_id);
create index if not exists idx_ip_addresses_ip on public.ip_addresses (ip_address);

-- IP'ye ilişkin ASN bilgisi. Sorgu başarısız olduysa kayıt 'error', bulunamadıysa 'not_found' olur;
-- eksik veri güvenli ya da riskli sayılmaz.
create table if not exists public.asn_records (
  id              uuid primary key default gen_random_uuid(),
  analysis_id     uuid not null references public.analyses(id) on delete cascade,
  ip_address_id   uuid not null references public.ip_addresses(id) on delete cascade,
  asn             bigint,
  as_name         text,
  org_name        text,
  bgp_prefix      cidr,
  registry        text,
  country_code    char(2),      -- kayıt (registry) ülkesi; IP'nin fiziksel konumu DEĞİLDİR
  lookup_status   text not null default 'ok',
  error_message   text,
  source_id       uuid references public.evidence_sources(id),
  collected_at    timestamptz not null default now(),
  constraint asn_records_asn_range check (asn is null or (asn >= 0 and asn <= 4294967295)),
  constraint asn_records_status_valid check (lookup_status in ('ok', 'not_found', 'error')),
  constraint asn_records_unique_per_ip_source unique (ip_address_id, source_id)
);
create index if not exists idx_asn_records_analysis on public.asn_records (analysis_id);
create index if not exists idx_asn_records_asn on public.asn_records (asn);

-- Standart feature seti (Aşama 5), şema sürümüyle birlikte
create table if not exists public.infrastructure_features (
  analysis_id     uuid primary key references public.analyses(id) on delete cascade,
  schema_version  text not null,
  features        jsonb not null,
  created_at      timestamptz not null default now()
);

-- Pipeline aşamalarında oluşan hatalar (Aşama 4: hata durumlarının kaydedilmesi)
create table if not exists public.collection_errors (
  id           bigint generated always as identity primary key,
  analysis_id  uuid not null references public.analyses(id) on delete cascade,
  stage        text not null,
  entity       text,
  error_type   text not null,
  message      text,
  created_at   timestamptz not null default now(),
  constraint collection_errors_stage_valid check (
    stage in ('collection','cleaning','feature','analysis','anomaly','scoring','evidence')
  )
);
create index if not exists idx_collection_errors_analysis on public.collection_errors (analysis_id);
