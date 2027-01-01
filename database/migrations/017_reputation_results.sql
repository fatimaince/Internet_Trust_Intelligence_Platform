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
      and target_host !~ '[/@?#[:space:]]'
    ),
  constraint reputation_results_collection_valid
    check (collection_status in ('success', 'partial', 'failed')),
  constraint reputation_results_sources_valid
    check (array_position(sources, null) is null
      and (select count(*) = count(distinct source) from unnest(sources) as source)
      and not exists (select 1 from unnest(sources) as source where source !~ '^[a-z0-9_]{1,64}$')),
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
