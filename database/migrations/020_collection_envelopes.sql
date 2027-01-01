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
