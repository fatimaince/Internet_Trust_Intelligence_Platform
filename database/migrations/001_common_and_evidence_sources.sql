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
