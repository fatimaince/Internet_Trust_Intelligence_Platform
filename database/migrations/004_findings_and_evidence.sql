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
