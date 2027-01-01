-- 019: Store Infrastructure common collection envelopes in PostgreSQL.
-- Only the safe Infrastructure projection is persisted; provider payloads,
-- raw URLs, and arbitrary exception messages are intentionally excluded.

create table if not exists public.collection_envelopes (
  collection_id uuid primary key,
  assessment_id uuid not null,
  schema_version text not null default '1.0',
  module text not null default 'infrastructure',
  target_host text not null,
  sources text[] not null default '{}',
  collected_at timestamptz not null,
  collection_status text not null,
  raw_data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),

  constraint collection_envelopes_schema_version_valid
    check (schema_version = '1.0'),
  constraint collection_envelopes_module_valid
    check (module = 'infrastructure'),
  constraint collection_envelopes_target_valid
    check (
      char_length(target_host) between 1 and 253
      and target_host = lower(target_host)
      and target_host !~ '[[:space:]/@?#]'
    ),
  constraint collection_envelopes_status_valid
    check (collection_status in ('success', 'partial', 'failed')),
  constraint collection_envelopes_sources_valid
    check (sources <@ array['dns', 'cymru']::text[]),
  constraint collection_envelopes_raw_data_valid
    check (
      jsonb_typeof(raw_data) = 'object'
      and raw_data - array[
        'ip_address', 'asn', 'organization', 'country', 'network', 'hosting_provider'
      ]::text[] = '{}'::jsonb
    ),
  constraint collection_envelopes_assessment_module_id_unique
    unique (assessment_id, module, collection_id)
);

create index if not exists idx_collection_envelopes_assessment
  on public.collection_envelopes (assessment_id, collected_at desc);
create index if not exists idx_collection_envelopes_target_history
  on public.collection_envelopes (target_host, collected_at desc);

alter table public.collection_envelopes enable row level security;
revoke all on public.collection_envelopes from anon, authenticated;
grant select, insert on public.collection_envelopes to service_role;
