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
