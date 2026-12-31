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
