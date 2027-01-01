-- 019: Compare Reputation history only between records of exactly the same URL.
-- Holds a keyed code, never the URL. Existing rows keep NULL and are not compared.
alter table public.reputation_results
  add column if not exists target_key text
  constraint reputation_results_target_key_valid
    check (target_key is null or target_key ~ '^[0-9a-f]{64}$');
