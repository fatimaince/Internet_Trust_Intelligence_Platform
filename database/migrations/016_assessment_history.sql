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
