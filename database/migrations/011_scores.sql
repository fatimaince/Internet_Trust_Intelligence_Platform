-- 011: Skor kararları (Aşama 8)
-- Karar: risk_score ve confidence_score 0-100 aralığındadır. risk_score NULL = değerlendirilemedi (0 "güvenli" demek olurdu).
alter table public.analyses
  add column if not exists confidence_level text,
  add column if not exists assessment_status text,   -- assessed | partial | not_assessable
  add column if not exists score_breakdown jsonb;    -- risk katkıları + confidence bileşenleri (açıklanabilirlik)

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'analyses_risk_score_range') then
    alter table public.analyses add constraint analyses_risk_score_range
      check (risk_score is null or (risk_score >= 0 and risk_score <= 100));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'analyses_confidence_score_range') then
    alter table public.analyses add constraint analyses_confidence_score_range
      check (confidence_score is null or (confidence_score >= 0 and confidence_score <= 100));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'analyses_assessment_status_valid') then
    alter table public.analyses add constraint analyses_assessment_status_valid
      check (assessment_status is null or assessment_status in ('assessed','partial','not_assessable'));
  end if;
end $$;

comment on column public.analyses.risk_score is 'Altyapı risk düzeyi, 0-100 (yüksek = daha riskli). NULL = değerlendirilemedi.';
comment on column public.analyses.confidence_score is 'Sonucun güvenilirliği, 0-100. Risk skorundan bağımsız hesaplanır.';
