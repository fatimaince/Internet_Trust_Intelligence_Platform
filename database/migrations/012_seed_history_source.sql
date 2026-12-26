-- 012: Geçmiş karşılaştırma (baseline) kanıtları için iç kaynak kaydı (Aşama 9)
insert into public.evidence_sources (code, name, description, requires_api_key)
values (
  'analysis_history',
  'Önceki analizler (iç kayıt)',
  'Aynı domain''in daha önce kaydedilmiş analizleri. Veriler özgün olarak dns/team_cymru_dns kaynaklarından gelmiştir; bu kaynak yalnızca karşılaştırma (baseline) kanıtlarını işaretler.',
  false
)
on conflict (code) do nothing;

create index if not exists idx_evidence_analysis_source on public.evidence (analysis_id, source_id);
