-- PostgreSQL 16 integration smoke test for migrations 016-019.
-- The workflow creates anon/authenticated/service_role before applying migrations.

set role service_role;

do $smoke$
declare
  v_assessment_id uuid := gen_random_uuid();
  v_collection_id uuid := gen_random_uuid();
  v_reservation_id uuid;
  v_active_reservation_id uuid;
  v_key uuid := gen_random_uuid();
  v_now timestamptz := clock_timestamp();
  v_decision jsonb;
  v_replay jsonb;
  v_conflict jsonb;
  v_active jsonb;
  v_capacity jsonb;
  v_released jsonb;
begin
  v_decision := public.reserve_assessment_admission(
    'smoke.example', v_key, repeat('a', 64), 2, 900
  );
  if v_decision->>'outcome' <> 'reserved' then
    raise exception 'Expected initial reservation, got %', v_decision;
  end if;
  v_reservation_id := (v_decision->>'reservation_id')::uuid;

  if not public.renew_assessment_admission(v_reservation_id, 900) then
    raise exception 'Active reservation could not be renewed';
  end if;

  perform public.finalize_assessment_bundle(
    v_reservation_id,
    jsonb_build_object(
      'assessment_id', v_assessment_id,
      'target_type', 'domain',
      'display_target', 'smoke.example',
      'status', 'failed',
      'trust_status', 'not_assessable',
      'trust_risk_score', null,
      'trust_score', null,
      'trust_confidence_score', null,
      'trust_score_model_version', null,
      'error_code', null,
      'started_at', v_now,
      'completed_at', v_now
    ),
    jsonb_build_array(jsonb_build_object(
      'module_run_id', gen_random_uuid(),
      'assessment_id', v_assessment_id,
      'module', 'domain',
      'analysis_id', null,
      'collection_ids', '[]'::jsonb,
      'execution_status', 'failed',
      'collection_status', 'failed',
      'persistence_status', 'not_attempted',
      'data_quality', 'insufficient',
      'risk_score', null,
      'confidence_score', null,
      'score_model_version', null,
      'finding_ids', '[]'::jsonb,
      'evidence_ids', '[]'::jsonb,
      'error_code', 'collection_failed',
      'started_at', v_now,
      'completed_at', v_now
    ))
  );

  if public.renew_assessment_admission(v_reservation_id, 900) then
    raise exception 'Completed reservation must not be renewed';
  end if;

  if not exists (
    select 1 from public.assessment_records
    where assessment_id = v_assessment_id and status = 'failed'
  ) then
    raise exception 'Assessment parent record was not persisted';
  end if;
  if not exists (
    select 1 from public.assessment_module_runs
    where assessment_id = v_assessment_id and module = 'domain'
  ) then
    raise exception 'Assessment module snapshot was not persisted';
  end if;

  v_replay := public.reserve_assessment_admission(
    'smoke.example', v_key, repeat('a', 64), 2, 900
  );
  if v_replay->>'outcome' <> 'replay'
     or (v_replay->>'assessment_id')::uuid <> v_assessment_id then
    raise exception 'Expected completed idempotency replay, got %', v_replay;
  end if;

  v_conflict := public.reserve_assessment_admission(
    'other.example', v_key, repeat('b', 64), 2, 900
  );
  if v_conflict->>'outcome' <> 'conflict' then
    raise exception 'Expected idempotency conflict, got %', v_conflict;
  end if;

  v_active := public.reserve_assessment_admission(
    'active.example', null, repeat('c', 64), 1, 900
  );
  if v_active->>'outcome' <> 'reserved' then
    raise exception 'Expected active reservation, got %', v_active;
  end if;
  v_active_reservation_id := (v_active->>'reservation_id')::uuid;

  v_decision := public.reserve_assessment_admission(
    'active.example', null, repeat('d', 64), 1, 900
  );
  if v_decision->>'outcome' <> 'active' then
    raise exception 'Expected same-target active response, got %', v_decision;
  end if;

  v_capacity := public.reserve_assessment_admission(
    'full.example', null, repeat('e', 64), 1, 900
  );
  if v_capacity->>'outcome' <> 'capacity' then
    raise exception 'Expected global capacity response, got %', v_capacity;
  end if;

  perform public.release_assessment_admission(v_active_reservation_id);
  if public.renew_assessment_admission(v_active_reservation_id, 900) then
    raise exception 'Released reservation must not be renewable';
  end if;

  v_released := public.reserve_assessment_admission(
    'active.example', null, repeat('f', 64), 1, 900
  );
  if v_released->>'outcome' <> 'reserved' then
    raise exception 'Released target could not be reserved again: %', v_released;
  end if;
  perform public.release_assessment_admission((v_released->>'reservation_id')::uuid);

  insert into public.collection_envelopes (
    collection_id, assessment_id, schema_version, module, target_host,
    sources, collected_at, collection_status, raw_data
  ) values (
    v_collection_id, v_assessment_id, '1.0', 'infrastructure', 'smoke.example',
    array['dns', 'cymru'], v_now, 'success',
    jsonb_build_object(
      'ip_address', '203.0.113.7',
      'asn', 'AS64500',
      'organization', 'Example Network',
      'country', 'ZZ',
      'network', '203.0.113.0/24',
      'hosting_provider', null
    )
  );

  if not exists (
    select 1 from public.collection_envelopes
    where collection_id = v_collection_id
      and assessment_id = v_assessment_id
      and target_host = 'smoke.example'
      and raw_data->>'ip_address' = '203.0.113.7'
  ) then
    raise exception 'Infrastructure collection envelope was not persisted';
  end if;

  if has_table_privilege('anon', 'public.collection_envelopes', 'SELECT')
     or has_table_privilege('authenticated', 'public.collection_envelopes', 'SELECT') then
    raise exception 'Collection envelope table must not be readable by anon/authenticated';
  end if;
  if not has_table_privilege('service_role', 'public.collection_envelopes', 'SELECT')
     or not has_table_privilege('service_role', 'public.collection_envelopes', 'INSERT') then
    raise exception 'Service role is missing collection envelope privileges';
  end if;
end;
$smoke$;

reset role;
