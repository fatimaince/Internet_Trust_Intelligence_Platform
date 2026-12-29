-- 014: Requires 013_behavior_results.sql. Existing rows keep three NULLs.
do $migration$
declare
  target_table regclass := to_regclass('public.behavior_results');
  column_spec record;
begin
  if target_table is null then
    raise exception 'Missing public.behavior_results. Apply 013_behavior_results.sql first.';
  end if;

  alter table public.behavior_results
    add column if not exists risk_score smallint,
    add column if not exists risk_contributions jsonb,
    add column if not exists score_model_version text;

  for column_spec in
    select * from (values
      ('risk_score', 'smallint'::regtype),
      ('risk_contributions', 'jsonb'::regtype),
      ('score_model_version', 'text'::regtype)
    ) as expected(col, typ)
  loop
    if not exists (
      select 1 from pg_attribute
      where attrelid = target_table and attname = column_spec.col
        and atttypid = column_spec.typ and not attisdropped
        and not attnotnull and not atthasdef
    ) then
      raise exception 'Incompatible behavior_results.%: expected nullable % without default',
        column_spec.col, column_spec.typ;
    end if;
  end loop;

  if not exists (
    select 1 from pg_constraint
    where conrelid = target_table and conname = 'behavior_results_risk_v1'
      and contype = 'c' and convalidated
  ) then
    alter table public.behavior_results
      add constraint behavior_results_risk_v1 check ((
        (score_model_version is null and risk_score is null and risk_contributions is null)
        or (
          score_model_version = '1.0'
          and jsonb_typeof(risk_contributions) = 'object'
          and risk_contributions <@ '{
            "HTTPS_REDIRECT_DOWNGRADE":50, "HTTPS_NOT_USED":40,
            "HSTS_NOT_EFFECTIVE":10, "CSP_MISSING":5
          }'::jsonb
          and position('.' in risk_contributions::text) = 0
          and not (risk_contributions ? 'HTTPS_NOT_USED'
                   and risk_contributions ?| array['HTTPS_REDIRECT_DOWNGRADE','HSTS_NOT_EFFECTIVE'])
          and (
            (risk_score is null and risk_contributions = '{}'::jsonb)
            or (
              collection_status = 'success'
              and jsonb_typeof(observation -> 'status_code') = 'number'
              and jsonb_typeof(observation -> 'https_enabled') = 'boolean'
              and risk_score between 0 and 100
              and risk_score =
                case when risk_contributions ? 'HTTPS_REDIRECT_DOWNGRADE' then 50 else 0 end
                + case when risk_contributions ? 'HTTPS_NOT_USED' then 40 else 0 end
                + case when risk_contributions ? 'HSTS_NOT_EFFECTIVE' then 10 else 0 end
                + case when risk_contributions ? 'CSP_MISSING' then 5 else 0 end
            )
          )
        )
      ) is true);
  end if;
end;
$migration$;
