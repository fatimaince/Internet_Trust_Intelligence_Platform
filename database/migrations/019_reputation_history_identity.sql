-- 019: Compare Reputation history only between records of exactly the same target.
-- Holds keyed codes and provider verdicts, never a full URL or an indicator.
-- Existing rows keep NULL and are not used as an anomaly baseline.
alter table public.reputation_results
  add column if not exists target_key text
  constraint reputation_results_target_key_valid
    check (target_key is null or target_key ~ '^[0-9a-f]{64}$'),
  add column if not exists scope_version text
  constraint reputation_results_scope_version_valid
    check (scope_version is null or char_length(scope_version) between 1 and 32),
  add column if not exists provider_verdicts jsonb
  constraint reputation_results_provider_verdicts_valid
    check (provider_verdicts is null or jsonb_typeof(provider_verdicts) = 'object'),
  add column if not exists indicator_codes jsonb
  constraint reputation_results_indicator_codes_valid
    check (indicator_codes is null or jsonb_typeof(indicator_codes) = 'object');
