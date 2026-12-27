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
