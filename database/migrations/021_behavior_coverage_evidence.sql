-- Behavior v1. No backfill: old snapshots do not prove measurement coverage.
begin;

alter table public.behavior_results
  add column if not exists confidence_score smallint check (confidence_score between 0 and 100),
  add column if not exists confidence_checks jsonb check (jsonb_typeof(confidence_checks) = 'object');

-- A single insert and transaction. The parent uses the existing Behavior ID.
-- An ID conflict aborts the whole write. Never adopt another module's parent.
create or replace function public.publish_behavior_observation()
returns trigger language plpgsql security invoker set search_path = '' as $$
declare
  item jsonb;
  finding_id_value uuid;
  label text;
  reason text;
begin
  if new.source_id is not null and not exists (
    select 1 from public.evidence_sources where id = new.source_id and code = 'http_observation'
  ) then
    raise exception 'Unexpected Behavior source';
  end if;

  insert into public.analyses
    (id, module, domain, status, risk_score, confidence_score, score_model_version,
     started_at, completed_at, assessment_status)
  values
    (new.analysis_id, 'behavior', new.host,
     case when new.collection_status = 'failed' then 'failed' else 'completed' end,
     new.risk_score, new.confidence_score, new.score_model_version, new.observed_at, new.analyzed_at,
     case when new.collection_status = 'partial' then 'partial'
          when new.risk_score is null then 'not_assessable' else 'assessed' end);

  for item in select value from jsonb_array_elements(new.findings_snapshot) loop
    -- Static rule metadata only. Never copy response text, URLs or header values.
    select title, description into strict label, reason from (values
      ('REDIRECT_REVISIT', 'Yönlendirme aynı adrese döndü', 'Zincir önceki bir adrese döndü'),
      ('HTTP_NO_RESPONSE', 'HTTP yanıtı alınamadı', 'Bir HTTP durum kodu yok'),
      ('HTTP_STATUS_OBSERVED', 'HTTP durum kodu gözlendi', 'Bir HTTP durum kodu var'),
      ('HTTPS_USED', 'HTTPS kullanıldı', 'Son HTTP yanıtı HTTPS üzerinden alındı'),
      ('HTTPS_NOT_USED', 'HTTPS kullanılmadı', 'Son HTTP yanıtı HTTP üzerinden alındı'),
      ('HSTS_EFFECTIVE', 'HSTS etkin', 'HTTPS yanıtında etkin pozitif max-age HSTS var'),
      ('HSTS_NOT_EFFECTIVE', 'HSTS etkin değil', 'HSTS koruması gözlenen yanıt için etkin değil'),
      ('HSTS_UNASSESSABLE', 'HSTS değerlendirilemedi', 'HSTS için gereken HTTPS bilgisi eksik'),
      ('CSP_PRESENT', 'CSP başlığı gözlendi', 'Content-Security-Policy başlığı mevcut'),
      ('CSP_MISSING', 'CSP başlığı gözlenmedi', 'Content-Security-Policy başlığı mevcut değil'),
      ('CONTENT_TYPE_MISSING', 'İçerik türü belirtilmedi', 'HTTP yanıtında Content-Type yok'),
      ('HTML_PAGE_TITLE_PRESENT', 'HTML sayfa başlığı gözlendi', 'HTML yanıtından sayfa başlığı çıkarıldı'),
      ('HTML_PAGE_TITLE_MISSING', 'HTML sayfa başlığı çıkarılamadı', 'HTML yanıtında sayfa başlığı bulunmadı'),
      ('NON_HTML_CONTENT', 'HTML olmayan içerik', 'Yanıtın içerik türü HTML değil'),
      ('REDIRECTS_OBSERVED', 'Yönlendirme zinciri gözlendi', 'En az bir yönlendirme adımı var'),
      ('NO_REDIRECTS_OBSERVED', 'Yönlendirme gözlenmedi', 'HTTP yanıtına yönlendirme olmadan ulaşıldı'),
      ('HTTPS_REDIRECT_DOWNGRADE', 'HTTPS yönlendirmesi HTTP''ye düştü', 'Bir yönlendirme HTTPS kaynağından HTTP hedefine geçti')
    ) as rules(code, title, description) where code = item->>'code';

    insert into public.findings
      (analysis_id, code, title, rationale, severity, is_anomaly, entity, category, rule_version)
    values
      (new.analysis_id, item->>'code', label, reason, item->>'severity',
       (item->>'is_anomaly')::boolean, new.host, item->>'category', new.rules_version)
    returning id into finding_id_value;

    if new.source_id is not null and item->>'code' <> 'HTTP_NO_RESPONSE'
       and (new.observation->>'status_code' is not null or (new.observation->>'redirect_count')::int > 0) then
      insert into public.evidence
        (analysis_id, finding_id, source_id, entity, observed_at, collected_at, description, severity, raw)
      values
        (new.analysis_id, finding_id_value, new.source_id, new.host, new.observed_at, new.observed_at,
         reason, item->>'severity', jsonb_build_object(
           'status_code', (new.observation->>'status_code')::int,
           'redirect_count', (new.observation->>'redirect_count')::int,
           'https_enabled', (new.observation->>'https_enabled')::boolean,
           'has_hsts', (new.derived_features->>'has_hsts')::boolean,
           'has_csp', (new.derived_features->>'has_csp')::boolean));
    end if;
  end loop;
  return new;
end;
$$;

drop trigger if exists trg_behavior_observation on public.behavior_results;
create trigger trg_behavior_observation after insert on public.behavior_results
  for each row when (new.confidence_checks is not null)
  execute function public.publish_behavior_observation();

commit;
