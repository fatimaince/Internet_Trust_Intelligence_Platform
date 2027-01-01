-- 018: Coordinate active shared assessments and idempotent replays across API workers.
create table if not exists public.assessment_reservations (
  reservation_id uuid primary key,
  target_host text not null,
  idempotency_key uuid,
  fingerprint text not null,
  state text not null,
  assessment_id uuid,
  lease_until timestamptz,
  replay_until timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint assessment_reservations_host_valid
    check (
      char_length(target_host) between 1 and 253
      and target_host = lower(target_host)
      and target_host !~ '[[:space:]/@?#]'
    ),
  constraint assessment_reservations_fingerprint_valid
    check (fingerprint ~ '^[0-9a-f]{64}$'),
  constraint assessment_reservations_state_valid
    check (state in ('running', 'completed', 'released', 'expired')),
  constraint assessment_reservations_state_fields_valid
    check (
      (state = 'running' and lease_until is not null and assessment_id is null and replay_until is null)
      or (state = 'completed' and lease_until is null and assessment_id is not null and replay_until is not null)
      or (state in ('released', 'expired') and lease_until is null and replay_until is not null)
    )
);

create unique index if not exists idx_assessment_reservations_idempotency
  on public.assessment_reservations (idempotency_key)
  where idempotency_key is not null;
create unique index if not exists idx_assessment_reservations_active_target
  on public.assessment_reservations (target_host)
  where state = 'running';
create index if not exists idx_assessment_reservations_lease
  on public.assessment_reservations (state, lease_until);

alter table public.assessment_reservations enable row level security;
revoke all on public.assessment_reservations from anon, authenticated;
grant select, insert, update, delete on public.assessment_reservations to service_role;

-- A transaction-scoped advisory lock serializes only admission decisions, not analyses.
create or replace function public.reserve_assessment_admission(
  p_target_host text,
  p_idempotency_key uuid,
  p_fingerprint text,
  p_max_active integer,
  p_lease_seconds integer
)
returns jsonb
language plpgsql
security invoker
set search_path = pg_catalog, public
as $function$
declare
  existing public.assessment_reservations%rowtype;
  active_count integer;
  new_id uuid := gen_random_uuid();
  now_at timestamptz := clock_timestamp();
begin
  if p_target_host is null
     or char_length(p_target_host) not between 1 and 253
     or p_target_host <> lower(p_target_host)
     or p_target_host ~ '[[:space:]/@?#]'
     or p_fingerprint is null
     or p_fingerprint !~ '^[0-9a-f]{64}
    raise exception 'Invalid assessment admission request' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(812734190124::bigint);

  update public.assessment_reservations
  set state = 'expired', lease_until = null, replay_until = now_at, updated_at = now_at
  where state = 'running' and lease_until <= now_at;

  delete from public.assessment_reservations
  where state in ('completed', 'released', 'expired')
    and replay_until <= now_at;

  if p_idempotency_key is not null then
    select * into existing
    from public.assessment_reservations
    where idempotency_key = p_idempotency_key
    for update;

    if found then
      if existing.fingerprint <> p_fingerprint then
        return jsonb_build_object('outcome', 'conflict');
      end if;
      if existing.state = 'running' then
        return jsonb_build_object('outcome', 'active');
      end if;
      if existing.state = 'completed' and existing.replay_until > now_at then
        return jsonb_build_object(
          'outcome', 'replay',
          'assessment_id', existing.assessment_id
        );
      end if;
    end if;
  end if;

  if exists (
    select 1 from public.assessment_reservations
    where target_host = p_target_host
      and state = 'running'
      and lease_until > now_at
  ) then
    return jsonb_build_object('outcome', 'active');
  end if;

  select count(*) into active_count
  from public.assessment_reservations
  where state = 'running' and lease_until > now_at;

  if active_count >= p_max_active then
    return jsonb_build_object('outcome', 'capacity');
  end if;

  insert into public.assessment_reservations (
    reservation_id, target_host, idempotency_key, fingerprint,
    state, lease_until, created_at, updated_at
  ) values (
    new_id, p_target_host, p_idempotency_key, p_fingerprint,
    'running', now_at + make_interval(secs => p_lease_seconds), now_at, now_at
  );

  return jsonb_build_object('outcome', 'reserved', 'reservation_id', new_id);
end;
$function$;

-- Persist the assessment and mark its admission completed in one transaction.
create or replace function public.finalize_assessment_bundle(
  p_reservation_id uuid,
  p_assessment jsonb,
  p_modules jsonb
)
returns void
language plpgsql
security invoker
set search_path = pg_catalog, public
as $function$
declare
  updated_count integer;
begin
  perform public.persist_assessment_bundle(p_assessment, p_modules);

  update public.assessment_reservations
  set state = 'completed',
      assessment_id = (p_assessment->>'assessment_id')::uuid,
      lease_until = null,
      replay_until = clock_timestamp() + interval '5 minutes',
      updated_at = clock_timestamp()
  where reservation_id = p_reservation_id
    and state = 'running'
    and lease_until > clock_timestamp();

  get diagnostics updated_count = row_count;
  if updated_count <> 1 then
    raise exception 'Assessment reservation expired or was already finalized'
      using errcode = '40001';
  end if;
end;
$function$;

create or replace function public.release_assessment_admission(p_reservation_id uuid)
returns void
language sql
security invoker
set search_path = pg_catalog, public
as $function$
  delete from public.assessment_reservations
  where reservation_id = p_reservation_id and state = 'running';
$function$;

revoke all on function public.reserve_assessment_admission(text, uuid, text, integer, integer)
  from public, anon, authenticated;
revoke all on function public.finalize_assessment_bundle(uuid, jsonb, jsonb)
  from public, anon, authenticated;
revoke all on function public.release_assessment_admission(uuid)
  from public, anon, authenticated;
grant execute on function public.reserve_assessment_admission(text, uuid, text, integer, integer)
  to service_role;
grant execute on function public.finalize_assessment_bundle(uuid, jsonb, jsonb)
  to service_role;
grant execute on function public.release_assessment_admission(uuid)
  to service_role;

     or p_max_active is null
     or p_max_active not between 1 and 64
     or p_lease_seconds is null
     or p_lease_seconds not between 60 and 7200 then
    raise exception 'Invalid assessment admission request' using errcode = '22023';
  end if;

  perform pg_advisory_xact_lock(812734190124::bigint);

  update public.assessment_reservations
  set state = 'expired', lease_until = null, replay_until = now_at, updated_at = now_at
  where state = 'running' and lease_until <= now_at;

  delete from public.assessment_reservations
  where state in ('completed', 'released', 'expired')
    and replay_until <= now_at;

  if p_idempotency_key is not null then
    select * into existing
    from public.assessment_reservations
    where idempotency_key = p_idempotency_key
    for update;

    if found then
      if existing.fingerprint <> p_fingerprint then
        return jsonb_build_object('outcome', 'conflict');
      end if;
      if existing.state = 'running' then
        return jsonb_build_object('outcome', 'active');
      end if;
      if existing.state = 'completed' and existing.replay_until > now_at then
        return jsonb_build_object(
          'outcome', 'replay',
          'assessment_id', existing.assessment_id
        );
      end if;
    end if;
  end if;

  if exists (
    select 1 from public.assessment_reservations
    where target_host = p_target_host
      and state = 'running'
      and lease_until > now_at
  ) then
    return jsonb_build_object('outcome', 'active');
  end if;

  select count(*) into active_count
  from public.assessment_reservations
  where state = 'running' and lease_until > now_at;

  if active_count >= p_max_active then
    return jsonb_build_object('outcome', 'capacity');
  end if;

  insert into public.assessment_reservations (
    reservation_id, target_host, idempotency_key, fingerprint,
    state, lease_until, created_at, updated_at
  ) values (
    new_id, p_target_host, p_idempotency_key, p_fingerprint,
    'running', now_at + make_interval(secs => p_lease_seconds), now_at, now_at
  );

  return jsonb_build_object('outcome', 'reserved', 'reservation_id', new_id);
end;
$function$;

-- Persist the assessment and mark its admission completed in one transaction.
create or replace function public.finalize_assessment_bundle(
  p_reservation_id uuid,
  p_assessment jsonb,
  p_modules jsonb
)
returns void
language plpgsql
security invoker
set search_path = pg_catalog, public
as $function$
declare
  updated_count integer;
begin
  perform public.persist_assessment_bundle(p_assessment, p_modules);

  update public.assessment_reservations
  set state = 'completed',
      assessment_id = (p_assessment->>'assessment_id')::uuid,
      lease_until = null,
      replay_until = clock_timestamp() + interval '5 minutes',
      updated_at = clock_timestamp()
  where reservation_id = p_reservation_id
    and state = 'running'
    and lease_until > clock_timestamp();

  get diagnostics updated_count = row_count;
  if updated_count <> 1 then
    raise exception 'Assessment reservation expired or was already finalized'
      using errcode = '40001';
  end if;
end;
$function$;

create or replace function public.release_assessment_admission(p_reservation_id uuid)
returns void
language sql
security invoker
set search_path = pg_catalog, public
as $function$
  delete from public.assessment_reservations
  where reservation_id = p_reservation_id and state = 'running';
$function$;

revoke all on function public.reserve_assessment_admission(text, uuid, text, integer, integer)
  from public, anon, authenticated;
revoke all on function public.finalize_assessment_bundle(uuid, jsonb, jsonb)
  from public, anon, authenticated;
revoke all on function public.release_assessment_admission(uuid)
  from public, anon, authenticated;
grant execute on function public.reserve_assessment_admission(text, uuid, text, integer, integer)
  to service_role;
grant execute on function public.finalize_assessment_bundle(uuid, jsonb, jsonb)
  to service_role;
grant execute on function public.release_assessment_admission(uuid)
  to service_role;
