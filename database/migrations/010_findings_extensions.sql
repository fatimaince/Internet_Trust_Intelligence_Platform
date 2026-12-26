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
