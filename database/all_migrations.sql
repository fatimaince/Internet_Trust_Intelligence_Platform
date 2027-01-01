-- 001: Ortak yardımcılar + Evidence Source Management (kaynak kayıt defteri)

create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- Analizde kullanılan her veri kaynağı burada kayıtlıdır (izlenebilirlik).
create table if not exists public.evidence_sources (
  id                uuid primary key default gen_random_uuid(),
  code              text not null unique,            -- ör. 'dns'
  name              text not null,
  description       text,
  base_url          text,
  terms_url         text,                            -- kullanım şartları sayfası
  requires_api_key  boolean not null default false,
  rate_limit_note   text,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now(),
  constraint evidence_sources_code_format check (code ~ '^[a-z0-9_]+$')
);

drop trigger if exists trg_evidence_sources_updated_at on public.evidence_sources;
create trigger trg_evidence_sources_updated_at
  before update on public.evidence_sources
  for each row execute function public.set_updated_at();
-- 002: Analiz kayıtları (bir domain için bir analiz çalıştırması)
-- NOT: Skor aralığı ve risk seviyeleri Aşama 8'de proje kararı olarak belirlenecek;
-- bu yüzden şimdilik risk_level serbest metin, skorlar için aralık kısıtı konmadı.
-- risk_score ve confidence_score bilinçli olarak AYRI kolonlardır.

create table if not exists public.analyses (
  id                  uuid primary key default gen_random_uuid(),
  domain              text not null,
  status              text not null default 'pending',
  risk_score          numeric(6,2),
  risk_level          text,
  confidence_score    numeric(6,2),
  score_model_version text,
  requested_by        text,
  error_message       text,
  started_at          timestamptz,
  completed_at        timestamptz,
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  constraint analyses_status_valid check (status in ('pending','running','completed','failed')),
  constraint analyses_domain_normalized check (domain = lower(domain) and char_length(domain) between 1 and 253)
);

create index if not exists idx_analyses_domain_created on public.analyses (domain, created_at desc);
create index if not exists idx_analyses_status on public.analyses (status);
create index if not exists idx_analyses_created on public.analyses (created_at desc);

drop trigger if exists trg_analyses_updated_at on public.analyses;
create trigger trg_analyses_updated_at
  before update on public.analyses
  for each row execute function public.set_updated_at();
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
-- 004: Bulgular (findings) ve kanıtlar (evidence)

create table if not exists public.findings (
  id           uuid primary key default gen_random_uuid(),
  analysis_id  uuid not null references public.analyses(id) on delete cascade,
  code         text not null,          -- ör. 'IP_ASN_MISMATCH'
  title        text not null,
  rationale    text not null,          -- her bulgu için gerekçe
  severity     text not null default 'info',
  is_anomaly   boolean not null default false,
  entity       text,                   -- ilgili IP/ASN/domain
  created_at   timestamptz not null default now(),
  constraint findings_severity_valid check (severity in ('info','low','medium','high','critical'))
);
create index if not exists idx_findings_analysis on public.findings (analysis_id);
create index if not exists idx_findings_anomaly on public.findings (analysis_id) where is_anomaly;

-- Evidence: hangi kaynaktan, ne zaman, hangi varlık için elde edildi?
create table if not exists public.evidence (
  id            uuid primary key default gen_random_uuid(),
  analysis_id   uuid not null references public.analyses(id) on delete cascade,
  finding_id    uuid references public.findings(id) on delete cascade,
  source_id     uuid not null references public.evidence_sources(id),
  entity        text not null,
  observed_at   timestamptz not null,
  collected_at  timestamptz not null default now(),
  description   text not null,
  severity      text not null default 'info',
  raw           jsonb,
  constraint evidence_severity_valid check (severity in ('info','low','medium','high','critical'))
);
create index if not exists idx_evidence_analysis on public.evidence (analysis_id);
create index if not exists idx_evidence_finding on public.evidence (finding_id);
create index if not exists idx_evidence_source on public.evidence (source_id);
-- 005: Erişim politikaları
-- Karar: Tüm veri erişimi FastAPI backend üzerinden yapılır. Backend service_role anahtarını kullanır
-- (RLS'i atlar). Tarayıcıdan doğrudan Supabase erişimi KAPALIDIR: RLS açık, anon/authenticated için
-- politika yok => varsayılan olarak reddedilir. İleride kullanıcı bazlı erişim gerekirse politika eklenir.

alter table public.evidence_sources        enable row level security;
alter table public.analyses                enable row level security;
alter table public.ip_addresses            enable row level security;
alter table public.asn_records             enable row level security;
alter table public.infrastructure_features enable row level security;
alter table public.collection_errors       enable row level security;
alter table public.findings                enable row level security;
alter table public.evidence                enable row level security;

revoke all on public.evidence_sources        from anon, authenticated;
revoke all on public.analyses                from anon, authenticated;
revoke all on public.ip_addresses            from anon, authenticated;
revoke all on public.asn_records             from anon, authenticated;
revoke all on public.infrastructure_features from anon, authenticated;
revoke all on public.collection_errors       from anon, authenticated;
revoke all on public.findings                from anon, authenticated;
revoke all on public.evidence                from anon, authenticated;
-- 006: Başlangıç kaynakları. ASN kaynağı Aşama 3'te, kullanım şartları kontrol edildikten sonra eklenecek.
insert into public.evidence_sources (code, name, description, requires_api_key)
values ('dns', 'DNS Resolver', 'Domain için A/AAAA kayıtları (dnspython ile sistem/yapılandırılmış çözümleyici).', false)
on conflict (code) do nothing;
-- 007: Team Cymru verisi için ek alanlar (Aşama 3)
alter table public.asn_records
  add column if not exists origin_asns bigint[],
  add column if not exists allocated_on date;

comment on column public.asn_records.asn is
  'Birincil origin ASN; birden fazla origin (MOAS/multihoming) varsa ilk eleman. Tümü origin_asns içindedir.';
comment on column public.asn_records.country_code is
  'Registry (RIR) kaydındaki ülke kodu. IP''nin fiziksel konumu DEĞİLDİR.';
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
-- 010: Analiz bulguları için ek alanlar (Aşama 6)
alter table public.findings
  add column if not exists category text,
  add column if not exists details jsonb,       -- etkilenen IP/ASN'ler, dayanak feature'lar, ek ayrıntılar
  add column if not exists rule_version text;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'findings_category_valid') then
    alter table public.findings
      add constraint findings_category_valid
      check (category is null or category in ('data_quality','characteristic','indicator','anomaly'));
  end if;
end $$;
-- 011: Skor kararları (Aşama 8)
-- Karar: risk_score ve confidence_score 0-100 aralığındadır. risk_score NULL = değerlendirilemedi (0 "güvenli" demek olurdu).
alter table public.analyses
  add column if not exists confidence_level text,
  add column if not exists assessment_status text,   -- assessed | partial | not_assessable
  add column if not exists score_breakdown jsonb;    -- risk katkıları + confidence bileşenleri (açıklanabilirlik)

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'analyses_risk_score_range') then
    alter table public.analyses add constraint analyses_risk_score_range
      check (risk_score is null or (risk_score >= 0 and risk_score <= 100));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'analyses_confidence_score_range') then
    alter table public.analyses add constraint analyses_confidence_score_range
      check (confidence_score is null or (confidence_score >= 0 and confidence_score <= 100));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'analyses_assessment_status_valid') then
    alter table public.analyses add constraint analyses_assessment_status_valid
      check (assessment_status is null or assessment_status in ('assessed','partial','not_assessable'));
  end if;
end $$;

comment on column public.analyses.risk_score is 'Altyapı risk düzeyi, 0-100 (yüksek = daha riskli). NULL = değerlendirilemedi.';
comment on column public.analyses.confidence_score is 'Sonucun güvenilirliği, 0-100. Risk skorundan bağımsız hesaplanır.';
-- 012: Geçmiş karşılaştırma (baseline) kanıtları için iç kaynak kaydı (Aşama 9)
insert into public.evidence_sources (code, name, description, requires_api_key)
values (
  'analysis_history',
  'Önceki analizler (iç kayıt)',
  'Aynı domain''in daha önce kaydedilmiş analizleri. Veriler özgün olarak dns/team_cymru_dns kaynaklarından gelmiştir; bu kaynak yalnızca karşılaştırma (baseline) kanıtlarını işaretler.',
  false
)
on conflict (code) do nothing;

create index if not exists idx_evidence_analysis_source on public.evidence (analysis_id, source_id);
-- 013: Behavior analiz sonuçları ve HTTP gözlem kaynağı
-- analysis_id Behavior'a özgüdür. Aynı assessment birden fazla collection içerebilir.
create table if not exists public.behavior_results (
  analysis_id        uuid primary key,
  assessment_id      uuid not null,
  collection_id      uuid unique not null,
  target             text not null,
  target_type        text not null,
  host               text not null,
  source_id          uuid references public.evidence_sources(id),
  collection_status  text not null,
  collection_error   text,
  observation        jsonb not null,
  derived_features   jsonb not null,
  rules_version      text not null,
  rules_evaluated    text[] not null,
  findings_snapshot  jsonb not null,
  schema_version     text not null,
  observed_at        timestamptz not null,
  analyzed_at        timestamptz not null,
  created_at         timestamptz not null default now(),

  constraint behavior_results_ids_distinct check (
    analysis_id <> assessment_id and analysis_id <> collection_id and assessment_id <> collection_id
  ),
  constraint behavior_results_target_type_valid check (target_type in ('domain', 'url', 'ip')),
  -- URL'de yalnızca şema ve host saklanır. IPv6 adresi URL içinde köşeli parantez alır.
  constraint behavior_results_target_valid check (
    (collection_status = 'failed' and target = '[redacted]' and host = '[redacted]')
    or (
      host ~ '^([a-z0-9.-]+|[0-9a-f]*:[0-9a-f:]*:[0-9a-f:]*)$' and
      case
        when target_type <> 'url' then target = host
        when position(':' in host) > 0 then target in ('http://[' || host || ']', 'https://[' || host || ']')
        else target in ('http://' || host, 'https://' || host)
      end
    )
  ),
  constraint behavior_results_status_valid check (collection_status in ('success', 'partial', 'failed')),
  constraint behavior_results_error_valid check (
    collection_error is not distinct from
      case when collection_status <> 'success' then 'collection_' || collection_status end
  ),
  constraint behavior_results_observation_valid check (jsonb_typeof(observation) = 'object'),
  constraint behavior_results_features_valid check (jsonb_typeof(derived_features) = 'object'),
  constraint behavior_results_findings_valid check (jsonb_typeof(findings_snapshot) = 'array'),
  constraint behavior_results_rules_version_valid check (
    char_length(rules_version) <= 32 and rules_version ~ '^[0-9]+([.][0-9]+)*$'
  ),
  constraint behavior_results_schema_version_valid check (schema_version = '1.0'),
  constraint behavior_results_times_valid check (analyzed_at >= observed_at)
);

-- 005 ile aynı erişim modeli: yalnızca backend, tarayıcıya doğrudan erişim yok.
alter table public.behavior_results enable row level security;
revoke all on public.behavior_results from anon, authenticated;

create index if not exists idx_behavior_results_host_analyzed_at
  on public.behavior_results (host, analyzed_at desc);
create index if not exists idx_behavior_results_assessment_analyzed_at
  on public.behavior_results (assessment_id, analyzed_at desc);

insert into public.evidence_sources (code, name, description, requires_api_key)
values (
  'http_observation',
  'HTTP/HTTPS gözlemi',
  'Behavior modülünün HTTP yanıtı, yönlendirme ve güvenlik başlığı gözlemleri.',
  false
)
on conflict (code) do nothing;
-- 014: Requires 013_behavior_results.sql. Existing rows keep three NULLs.
do $migration$
declare
  target_table regclass := to_regclass('public.behavior_results');
  column_spec record;
begin
  if target_table is null then
    raise exception 'Missing public.behavior_results. Apply 013_behavior_results.sql first.';
  end if;

  alter table public.behavior_results
    add column if not exists risk_score smallint,
    add column if not exists risk_contributions jsonb,
    add column if not exists score_model_version text;

  for column_spec in
    select * from (values
      ('risk_score', 'smallint'::regtype),
      ('risk_contributions', 'jsonb'::regtype),
      ('score_model_version', 'text'::regtype)
    ) as expected(col, typ)
  loop
    if not exists (
      select 1 from pg_attribute
      where attrelid = target_table and attname = column_spec.col
        and atttypid = column_spec.typ and not attisdropped
        and not attnotnull and not atthasdef
    ) then
      raise exception 'Incompatible behavior_results.%: expected nullable % without default',
        column_spec.col, column_spec.typ;
    end if;
  end loop;

  if not exists (
    select 1 from pg_constraint
    where conrelid = target_table and conname = 'behavior_results_risk_v1'
      and contype = 'c' and convalidated
  ) then
    alter table public.behavior_results
      add constraint behavior_results_risk_v1 check ((
        (score_model_version is null and risk_score is null and risk_contributions is null)
        or (
          score_model_version = '1.0'
          and jsonb_typeof(risk_contributions) = 'object'
          and risk_contributions <@ '{
            "HTTPS_REDIRECT_DOWNGRADE":50, "HTTPS_NOT_USED":40,
            "HSTS_NOT_EFFECTIVE":10, "CSP_MISSING":5
          }'::jsonb
          and position('.' in risk_contributions::text) = 0
          and not (risk_contributions ? 'HTTPS_NOT_USED'
                   and risk_contributions ?| array['HTTPS_REDIRECT_DOWNGRADE','HSTS_NOT_EFFECTIVE'])
          and (
            (risk_score is null and risk_contributions = '{}'::jsonb)
            or (
              collection_status = 'success'
              and jsonb_typeof(observation -> 'status_code') = 'number'
              and jsonb_typeof(observation -> 'https_enabled') = 'boolean'
              and risk_score between 0 and 100
              and risk_score =
                case when risk_contributions ? 'HTTPS_REDIRECT_DOWNGRADE' then 50 else 0 end
                + case when risk_contributions ? 'HTTPS_NOT_USED' then 40 else 0 end
                + case when risk_contributions ? 'HSTS_NOT_EFFECTIVE' then 10 else 0 end
                + case when risk_contributions ? 'CSP_MISSING' then 5 else 0 end
            )
          )
        )
      ) is true);
  end if;
end;
$migration$;
-- 015: Analiz kayıtlarını modül bazında izole et
-- Eski kayıtların modülü güvenilir biçimde çıkarılamadığı için module NULL kalır.
-- Yeni Domain ve Infrastructure kayıtları servis katmanında açık modül kimliğiyle oluşturulur.

alter table public.analyses
  add column if not exists module text;

do $$
begin
  if not exists (
    select 1
    from pg_constraint
    where conname = 'analyses_module_valid'
      and conrelid = 'public.analyses'::regclass
  ) then
    alter table public.analyses
      add constraint analyses_module_valid
      check (module is null or module in ('domain', 'infrastructure', 'behavior', 'reputation'));
  end if;
end
$$;

create index if not exists idx_analyses_module_domain_created
  on public.analyses (module, domain, created_at desc);

create index if not exists idx_analyses_module_status_created
  on public.analyses (module, status, created_at desc);
-- 016: Persist safe, queryable snapshots for shared assessments.
create table if not exists public.assessment_records (
  assessment_id uuid primary key,
  target_type text not null,
  display_target text not null,
  status text not null,
  trust_status text not null default 'not_calculated',
  trust_risk_score numeric(6,2),
  trust_score numeric(6,2),
  trust_confidence_score numeric(6,2),
  trust_score_model_version text,
  error_code text,
  started_at timestamptz not null,
  completed_at timestamptz not null,
  created_at timestamptz not null default now(),

  constraint assessment_records_target_type_valid
    check (target_type in ('domain', 'url')),
  constraint assessment_records_target_safe
    check (
      display_target = lower(display_target)
      and char_length(display_target) between 1 and 253
      and display_target ~ '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'
    ),
  constraint assessment_records_status_valid
    check (status in ('pending', 'running', 'completed', 'partial', 'failed')),
  constraint assessment_records_trust_status_valid
    check (trust_status in ('not_calculated', 'not_assessable', 'calculated')),
  constraint assessment_records_scores_valid
    check (
      (trust_risk_score is null or trust_risk_score between 0 and 100)
      and (trust_score is null or trust_score between 0 and 100)
      and (trust_confidence_score is null or trust_confidence_score between 0 and 100)
      and (
        (trust_status = 'calculated'
          and trust_score_model_version is not null
          and (trust_risk_score is not null or trust_score is not null))
        or
        (trust_status <> 'calculated'
          and trust_risk_score is null
          and trust_score is null
          and trust_confidence_score is null
          and trust_score_model_version is null)
      )
    ),
  constraint assessment_records_error_valid
    check (error_code is null or error_code in (
      'invalid_target', 'collection_failed', 'collection_partial', 'analysis_failed',
      'timeout', 'unsupported_target', 'unavailable', 'storage_failed', 'storage_conflict'
    )),
  constraint assessment_records_times_valid
    check (completed_at >= started_at)
);

create table if not exists public.assessment_module_runs (
  module_run_id uuid primary key,
  assessment_id uuid not null references public.assessment_records(assessment_id) on delete cascade,
  module text not null,
  analysis_id uuid,
  collection_ids uuid[] not null default '{}',
  execution_status text not null,
  collection_status text,
  persistence_status text not null default 'not_attempted',
  data_quality text not null default 'unknown',
  risk_score numeric(6,2),
  confidence_score numeric(6,2),
  score_model_version text,
  finding_ids uuid[] not null default '{}',
  evidence_ids uuid[] not null default '{}',
  error_code text,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now(),

  constraint assessment_module_runs_module_valid
    check (module in ('domain', 'infrastructure', 'behavior', 'reputation')),
  constraint assessment_module_runs_status_valid
    check (execution_status in ('pending', 'running', 'completed', 'partial', 'failed', 'timed_out', 'skipped')),
  constraint assessment_module_runs_collection_valid
    check (collection_status is null or collection_status in ('success', 'partial', 'failed')),
  constraint assessment_module_runs_persistence_valid
    check (persistence_status in ('not_attempted', 'saved', 'failed', 'conflict')),
  constraint assessment_module_runs_quality_valid
    check (data_quality in ('unknown', 'sufficient', 'partial', 'insufficient')),
  constraint assessment_module_runs_scores_valid
    check (
      (risk_score is null or risk_score between 0 and 100)
      and (confidence_score is null or confidence_score between 0 and 100)
      and (
        risk_score is null
        or (execution_status in ('completed', 'partial')
            and collection_status is distinct from 'failed'
            and data_quality <> 'insufficient')
      )
    ),
  constraint assessment_module_runs_error_valid
    check (error_code is null or error_code in (
      'invalid_target', 'collection_failed', 'collection_partial', 'analysis_failed',
      'timeout', 'unsupported_target', 'unavailable', 'storage_failed', 'storage_conflict'
    )),
  constraint assessment_module_runs_times_valid
    check (
      (started_at is null or completed_at is null or completed_at >= started_at)
      and (execution_status not in ('pending', 'running') or completed_at is null)
      and (execution_status <> 'pending' or started_at is null)
    ),
  constraint assessment_module_runs_one_per_module unique (assessment_id, module)
);

create index if not exists idx_assessment_records_started
  on public.assessment_records (started_at desc);
create index if not exists idx_assessment_records_target_started
  on public.assessment_records (display_target, started_at desc);
create index if not exists idx_assessment_module_runs_assessment
  on public.assessment_module_runs (assessment_id, module);

alter table public.assessment_records enable row level security;
alter table public.assessment_module_runs enable row level security;
revoke all on public.assessment_records from anon, authenticated;
revoke all on public.assessment_module_runs from anon, authenticated;
grant select, insert on public.assessment_records, public.assessment_module_runs to service_role;

-- One RPC keeps the parent snapshot and its module runs in one database transaction.
create or replace function public.persist_assessment_bundle(p_assessment jsonb, p_modules jsonb)
returns void
language plpgsql
security invoker
set search_path = pg_catalog, public
as $function$
declare
  module_row jsonb;
begin
  if jsonb_typeof(p_assessment) is distinct from 'object'
     or jsonb_typeof(p_modules) is distinct from 'array'
     or jsonb_array_length(p_modules) = 0 then
    raise exception 'Invalid assessment bundle' using errcode = '22023';
  end if;

  insert into public.assessment_records (
    assessment_id, target_type, display_target, status, trust_status,
    trust_risk_score, trust_score, trust_confidence_score, trust_score_model_version,
    error_code, started_at, completed_at
  ) values (
    (p_assessment->>'assessment_id')::uuid,
    p_assessment->>'target_type',
    p_assessment->>'display_target',
    p_assessment->>'status',
    p_assessment->>'trust_status',
    nullif(p_assessment->>'trust_risk_score', '')::numeric,
    nullif(p_assessment->>'trust_score', '')::numeric,
    nullif(p_assessment->>'trust_confidence_score', '')::numeric,
    p_assessment->>'trust_score_model_version',
    p_assessment->>'error_code',
    (p_assessment->>'started_at')::timestamptz,
    (p_assessment->>'completed_at')::timestamptz
  );

  for module_row in select value from jsonb_array_elements(p_modules)
  loop
    insert into public.assessment_module_runs (
      module_run_id, assessment_id, module, analysis_id, collection_ids,
      execution_status, collection_status, persistence_status, data_quality,
      risk_score, confidence_score, score_model_version, finding_ids, evidence_ids,
      error_code, started_at, completed_at
    ) values (
      (module_row->>'module_run_id')::uuid,
      (module_row->>'assessment_id')::uuid,
      module_row->>'module',
      nullif(module_row->>'analysis_id', '')::uuid,
      array(select value::uuid from jsonb_array_elements_text(coalesce(module_row->'collection_ids', '[]'::jsonb)) as x(value)),
      module_row->>'execution_status',
      module_row->>'collection_status',
      coalesce(module_row->>'persistence_status', 'not_attempted'),
      coalesce(module_row->>'data_quality', 'unknown'),
      nullif(module_row->>'risk_score', '')::numeric,
      nullif(module_row->>'confidence_score', '')::numeric,
      module_row->>'score_model_version',
      array(select value::uuid from jsonb_array_elements_text(coalesce(module_row->'finding_ids', '[]'::jsonb)) as x(value)),
      array(select value::uuid from jsonb_array_elements_text(coalesce(module_row->'evidence_ids', '[]'::jsonb)) as x(value)),
      module_row->>'error_code',
      nullif(module_row->>'started_at', '')::timestamptz,
      nullif(module_row->>'completed_at', '')::timestamptz
    );
  end loop;
end;
$function$;

revoke all on function public.persist_assessment_bundle(jsonb, jsonb) from public, anon, authenticated;
grant execute on function public.persist_assessment_bundle(jsonb, jsonb) to service_role;
-- 017: Persist safe Reputation analysis snapshots and historical results.
create table if not exists public.reputation_results (
  analysis_id uuid primary key,
  assessment_id uuid not null,
  collection_id uuid not null unique,
  target_type text not null,
  target_host text not null,
  collection_status text not null,
  sources text[] not null default '{}',
  rules_version text not null,
  score_model_version text not null,
  risk_score numeric(6,2),
  confidence_score numeric(6,2) not null,
  findings jsonb not null default '[]'::jsonb,
  collected_at timestamptz not null,
  analyzed_at timestamptz not null,
  created_at timestamptz not null default now(),

  constraint reputation_results_target_type_valid
    check (target_type in ('domain', 'url', 'ip')),
  constraint reputation_results_host_safe
    check (
      char_length(target_host) between 1 and 253
      and target_host = lower(target_host)
      and target_host !~ '[[:space:]/@?#]'
    ),
  constraint reputation_results_collection_valid
    check (collection_status in ('success', 'partial', 'failed')),
  constraint reputation_results_sources_valid
    check (array_position(sources, null) is null),
  constraint reputation_results_rules_version_valid
    check (rules_version ~ '^[0-9]+([.][0-9]+)*$'),
  constraint reputation_results_score_version_valid
    check (char_length(score_model_version) between 1 and 64),
  constraint reputation_results_scores_valid
    check (
      (risk_score is null or risk_score between 0 and 100)
      and confidence_score between 0 and 100
      and (
        (collection_status = 'failed' and risk_score is null and confidence_score = 0)
        or collection_status <> 'failed'
      )
    ),
  constraint reputation_results_findings_valid
    check (jsonb_typeof(findings) = 'array'),
  constraint reputation_results_times_valid
    check (analyzed_at >= collected_at)
);

create index if not exists idx_reputation_results_host_analyzed
  on public.reputation_results (target_host, analyzed_at desc);
create index if not exists idx_reputation_results_assessment
  on public.reputation_results (assessment_id, analyzed_at desc);
create index if not exists idx_reputation_results_collection
  on public.reputation_results (collection_id);

alter table public.reputation_results enable row level security;
revoke all on public.reputation_results from anon, authenticated;
grant select, insert on public.reputation_results to service_role;
-- 018: Coordinate active shared assessments and idempotent replays across API workers.

create table if not exists public.assessment_reservations (
  reservation_id uuid primary key,
  target_host text not null,
  idempotency_key uuid,
  fingerprint text not null,
  state text not null,
  assessment_id uuid,
  lease_until timestamptz,
  replay_until timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint assessment_reservations_host_valid
    check (
      char_length(target_host) between 1 and 253
      and target_host = lower(target_host)
      and target_host !~ '[[:space:]/@?#]'
    ),
  constraint assessment_reservations_fingerprint_valid
    check (fingerprint ~ '^[0-9a-f]{64}$'),
  constraint assessment_reservations_state_valid
    check (state in ('running', 'completed', 'released', 'expired')),
  constraint assessment_reservations_state_fields_valid
    check (
      (state = 'running' and lease_until is not null and assessment_id is null and replay_until is null)
      or (state = 'completed' and lease_until is null and assessment_id is not null and replay_until is not null)
      or (state in ('released', 'expired') and lease_until is null and replay_until is not null)
    )
);

create unique index if not exists idx_assessment_reservations_idempotency
  on public.assessment_reservations (idempotency_key)
  where idempotency_key is not null;
create unique index if not exists idx_assessment_reservations_active_target
  on public.assessment_reservations (target_host)
  where state = 'running';
create index if not exists idx_assessment_reservations_lease
  on public.assessment_reservations (state, lease_until);

alter table public.assessment_reservations enable row level security;
revoke all on public.assessment_reservations from anon, authenticated;
grant select, insert, update, delete on public.assessment_reservations to service_role;

-- A transaction-scoped advisory lock serializes only admission decisions, not analyses.
create or replace function public.reserve_assessment_admission(
  p_target_host text,
  p_idempotency_key uuid,
  p_fingerprint text,
  p_max_active integer,
  p_lease_seconds integer
)
returns jsonb
language plpgsql
security invoker
set search_path = pg_catalog, public
as $function$
declare
  existing public.assessment_reservations%rowtype;
  active_count integer;
  new_id uuid := gen_random_uuid();
  now_at timestamptz := clock_timestamp();
begin
  if p_target_host is null
     or char_length(p_target_host) not between 1 and 253
     or p_target_host <> lower(p_target_host)
     or p_target_host ~ '[[:space:]/@?#]'
     or p_fingerprint is null
     or p_fingerprint !~ '^[0-9a-f]{64}$'
     or p_max_active is null
     or p_max_active not between 1 and 64
     or p_lease_seconds is null
     or p_lease_seconds not between 60 and 7200 then
    raise exception 'Invalid assessment admission request' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(812734190124::bigint);

  update public.assessment_reservations
  set state = 'expired', lease_until = null, replay_until = now_at, updated_at = now_at
  where state = 'running' and lease_until <= now_at;

  delete from public.assessment_reservations
  where state in ('completed', 'released', 'expired')
    and replay_until <= now_at;

  if p_idempotency_key is not null then
    select * into existing
    from public.assessment_reservations
    where idempotency_key = p_idempotency_key
    for update;

    if found then
      if existing.fingerprint <> p_fingerprint then
        return jsonb_build_object('outcome', 'conflict');
      end if;
      if existing.state = 'running' then
        return jsonb_build_object('outcome', 'active');
      end if;
      if existing.state = 'completed' and existing.replay_until > now_at then
        return jsonb_build_object(
          'outcome', 'replay',
          'assessment_id', existing.assessment_id
        );
      end if;
    end if;
  end if;

  if exists (
    select 1 from public.assessment_reservations
    where target_host = p_target_host
      and state = 'running'
      and lease_until > now_at
  ) then
    return jsonb_build_object('outcome', 'active');
  end if;

  select count(*) into active_count
  from public.assessment_reservations
  where state = 'running' and lease_until > now_at;

  if active_count >= p_max_active then
    return jsonb_build_object('outcome', 'capacity');
  end if;

  insert into public.assessment_reservations (
    reservation_id, target_host, idempotency_key, fingerprint,
    state, lease_until, created_at, updated_at
  ) values (
    new_id, p_target_host, p_idempotency_key, p_fingerprint,
    'running', now_at + make_interval(secs => p_lease_seconds), now_at, now_at
  );

  return jsonb_build_object('outcome', 'reserved', 'reservation_id', new_id);
end;
$function$;

-- Extend only an active, unexpired reservation owned by the caller.
create or replace function public.renew_assessment_admission(
  p_reservation_id uuid,
  p_lease_seconds integer
)
returns boolean
language plpgsql
security invoker
set search_path = pg_catalog, public
as $function$
declare
  renewed_count integer;
begin
  if p_reservation_id is null
     or p_lease_seconds is null
     or p_lease_seconds not between 60 and 7200 then
    raise exception 'Invalid assessment lease renewal request' using errcode = '22023';
  end if;

  update public.assessment_reservations
  set lease_until = clock_timestamp() + make_interval(secs => p_lease_seconds),
      updated_at = clock_timestamp()
  where reservation_id = p_reservation_id
    and state = 'running'
    and lease_until > clock_timestamp();

  get diagnostics renewed_count = row_count;
  return renewed_count = 1;
end;
$function$;

-- Persist the assessment and mark its admission completed in one transaction.
create or replace function public.finalize_assessment_bundle(
  p_reservation_id uuid,
  p_assessment jsonb,
  p_modules jsonb
)
returns void
language plpgsql
security invoker
set search_path = pg_catalog, public
as $function$
declare
  updated_count integer;
begin
  perform public.persist_assessment_bundle(p_assessment, p_modules);

  update public.assessment_reservations
  set state = 'completed',
      assessment_id = (p_assessment->>'assessment_id')::uuid,
      lease_until = null,
      replay_until = clock_timestamp() + interval '5 minutes',
      updated_at = clock_timestamp()
  where reservation_id = p_reservation_id
    and state = 'running'
    and lease_until > clock_timestamp();

  get diagnostics updated_count = row_count;
  if updated_count <> 1 then
    raise exception 'Assessment reservation expired or was already finalized'
      using errcode = '40001';
  end if;
end;
$function$;

create or replace function public.release_assessment_admission(p_reservation_id uuid)
returns void
language sql
security invoker
set search_path = pg_catalog, public
as $function$
  delete from public.assessment_reservations
  where reservation_id = p_reservation_id and state = 'running';
$function$;

revoke all on function public.reserve_assessment_admission(text, uuid, text, integer, integer)
  from public, anon, authenticated;
revoke all on function public.renew_assessment_admission(uuid, integer)
  from public, anon, authenticated;
revoke all on function public.finalize_assessment_bundle(uuid, jsonb, jsonb)
  from public, anon, authenticated;
revoke all on function public.release_assessment_admission(uuid)
  from public, anon, authenticated;

grant execute on function public.reserve_assessment_admission(text, uuid, text, integer, integer)
  to service_role;
grant execute on function public.renew_assessment_admission(uuid, integer)
  to service_role;
grant execute on function public.finalize_assessment_bundle(uuid, jsonb, jsonb)
  to service_role;
grant execute on function public.release_assessment_admission(uuid)
  to service_role;
-- 019: Compare Reputation history only between records of exactly the same target.
-- Holds keyed codes and provider verdicts, never a full URL or an indicator.
-- Existing rows keep NULL and are not used as an anomaly baseline.
alter table public.reputation_results
  add column if not exists target_key text
  constraint reputation_results_target_key_valid
    check (target_key is null or target_key ~ '^[0-9a-f]{64}$'),
  add column if not exists scope_version text
  constraint reputation_results_scope_version_valid
    check (scope_version is null or char_length(scope_version) between 1 and 32),
  add column if not exists provider_verdicts jsonb
  constraint reputation_results_provider_verdicts_valid
    check (provider_verdicts is null or jsonb_typeof(provider_verdicts) = 'object'),
  add column if not exists indicator_codes jsonb
  constraint reputation_results_indicator_codes_valid
    check (indicator_codes is null or jsonb_typeof(indicator_codes) = 'object');
-- 020: Persist shared collection envelopes for all four analysis modules.
-- Migration 019 is reserved for Reputation history identity fields.
-- Keep this table aligned with backend/common/envelope.py (schema_version 1.0).

create table if not exists public.collection_envelopes (
  collection_id uuid primary key,
  assessment_id uuid not null,
  schema_version text not null default '1.0',
  module text not null,
  target text not null,
  sources text[] not null default '{}',
  collected_at timestamptz not null,
  collection_status text not null,
  raw_data jsonb not null,
  normalized_data jsonb,
  analysis_result jsonb,
  error text,

  constraint collection_envelopes_schema_version_valid
    check (schema_version = '1.0'),
  constraint collection_envelopes_module_valid
    check (module in ('domain', 'infrastructure', 'behavior', 'reputation')),
  constraint collection_envelopes_target_valid
    check (char_length(btrim(target)) > 0),
  constraint collection_envelopes_status_valid
    check (collection_status in ('success', 'partial', 'failed')),
  constraint collection_envelopes_sources_valid
    check (array_position(sources, null) is null),
  constraint collection_envelopes_raw_data_object
    check (jsonb_typeof(raw_data) = 'object'),
  constraint collection_envelopes_normalized_data_object
    check (normalized_data is null or jsonb_typeof(normalized_data) = 'object'),
  constraint collection_envelopes_analysis_result_object
    check (analysis_result is null or jsonb_typeof(analysis_result) = 'object')
);

create index if not exists idx_collection_envelopes_assessment_id
  on public.collection_envelopes (assessment_id);

create index if not exists idx_collection_envelopes_module_collected_at
  on public.collection_envelopes (module, collected_at desc);

alter table public.collection_envelopes enable row level security;

revoke all on public.collection_envelopes from anon, authenticated;
grant select, insert on public.collection_envelopes to service_role;

comment on table public.collection_envelopes is
  'Shared, validated collection envelopes produced by domain, infrastructure, behavior and reputation modules.';
-- Behavior v1. No backfill: old snapshots do not prove measurement coverage.
begin;

alter table public.behavior_results
  add column if not exists confidence_score smallint check (confidence_score between 0 and 100),
  add column if not exists confidence_checks jsonb check (jsonb_typeof(confidence_checks) = 'object');

-- A single insert and transaction. The parent uses the existing Behavior ID.
-- An ID conflict aborts the whole write. Never adopt another module's parent.
create or replace function public.publish_behavior_observation()
returns trigger language plpgsql security invoker set search_path = '' as $$
declare
  item jsonb;
  finding_id_value uuid;
  label text;
  reason text;
begin
  if new.source_id is not null and not exists (
    select 1 from public.evidence_sources where id = new.source_id and code = 'http_observation'
  ) then
    raise exception 'Unexpected Behavior source';
  end if;

  insert into public.analyses
    (id, module, domain, status, risk_score, confidence_score, score_model_version,
     started_at, completed_at, assessment_status)
  values
    (new.analysis_id, 'behavior', new.host,
     case when new.collection_status = 'failed' then 'failed' else 'completed' end,
     new.risk_score, new.confidence_score, new.score_model_version, new.observed_at, new.analyzed_at,
     case when new.collection_status = 'partial' then 'partial'
          when new.risk_score is null then 'not_assessable' else 'assessed' end);

  for item in select value from jsonb_array_elements(new.findings_snapshot) loop
    -- Static rule metadata only. Never copy response text, URLs or header values.
    select title, description into strict label, reason from (values
      ('REDIRECT_REVISIT', 'Yönlendirme aynı adrese döndü', 'Zincir önceki bir adrese döndü'),
      ('HTTP_NO_RESPONSE', 'HTTP yanıtı alınamadı', 'Bir HTTP durum kodu yok'),
      ('HTTP_STATUS_OBSERVED', 'HTTP durum kodu gözlendi', 'Bir HTTP durum kodu var'),
      ('HTTPS_USED', 'HTTPS kullanıldı', 'Son HTTP yanıtı HTTPS üzerinden alındı'),
      ('HTTPS_NOT_USED', 'HTTPS kullanılmadı', 'Son HTTP yanıtı HTTP üzerinden alındı'),
      ('HSTS_EFFECTIVE', 'HSTS etkin', 'HTTPS yanıtında etkin pozitif max-age HSTS var'),
      ('HSTS_NOT_EFFECTIVE', 'HSTS etkin değil', 'HSTS koruması gözlenen yanıt için etkin değil'),
      ('HSTS_UNASSESSABLE', 'HSTS değerlendirilemedi', 'HSTS için gereken HTTPS bilgisi eksik'),
      ('CSP_PRESENT', 'CSP başlığı gözlendi', 'Content-Security-Policy başlığı mevcut'),
      ('CSP_MISSING', 'CSP başlığı gözlenmedi', 'Content-Security-Policy başlığı mevcut değil'),
      ('CONTENT_TYPE_MISSING', 'İçerik türü belirtilmedi', 'HTTP yanıtında Content-Type yok'),
      ('HTML_PAGE_TITLE_PRESENT', 'HTML sayfa başlığı gözlendi', 'HTML yanıtından sayfa başlığı çıkarıldı'),
      ('HTML_PAGE_TITLE_MISSING', 'HTML sayfa başlığı çıkarılamadı', 'HTML yanıtında sayfa başlığı bulunmadı'),
      ('NON_HTML_CONTENT', 'HTML olmayan içerik', 'Yanıtın içerik türü HTML değil'),
      ('REDIRECTS_OBSERVED', 'Yönlendirme zinciri gözlendi', 'En az bir yönlendirme adımı var'),
      ('NO_REDIRECTS_OBSERVED', 'Yönlendirme gözlenmedi', 'HTTP yanıtına yönlendirme olmadan ulaşıldı'),
      ('HTTPS_REDIRECT_DOWNGRADE', 'HTTPS yönlendirmesi HTTP''ye düştü', 'Bir yönlendirme HTTPS kaynağından HTTP hedefine geçti')
    ) as rules(code, title, description) where code = item->>'code';

    insert into public.findings
      (analysis_id, code, title, rationale, severity, is_anomaly, entity, category, rule_version)
    values
      (new.analysis_id, item->>'code', label, reason, item->>'severity',
       (item->>'is_anomaly')::boolean, new.host, item->>'category', new.rules_version)
    returning id into finding_id_value;

    if new.source_id is not null and item->>'code' <> 'HTTP_NO_RESPONSE'
       and (new.observation->>'status_code' is not null or (new.observation->>'redirect_count')::int > 0) then
      insert into public.evidence
        (analysis_id, finding_id, source_id, entity, observed_at, collected_at, description, severity, raw)
      values
        (new.analysis_id, finding_id_value, new.source_id, new.host, new.observed_at, new.observed_at,
         reason, item->>'severity', jsonb_build_object(
           'status_code', (new.observation->>'status_code')::int,
           'redirect_count', (new.observation->>'redirect_count')::int,
           'https_enabled', (new.observation->>'https_enabled')::boolean,
           'has_hsts', (new.derived_features->>'has_hsts')::boolean,
           'has_csp', (new.derived_features->>'has_csp')::boolean));
    end if;
  end loop;
  return new;
end;
$$;

drop trigger if exists trg_behavior_observation on public.behavior_results;
create trigger trg_behavior_observation after insert on public.behavior_results
  for each row when (new.confidence_checks is not null)
  execute function public.publish_behavior_observation();

commit;
