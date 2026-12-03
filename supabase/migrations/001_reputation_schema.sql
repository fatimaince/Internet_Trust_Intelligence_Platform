-- Reputation Analizi modülü şeması
-- Supabase SQL Editor'de çalıştırın (ya da supabase CLI ile migration olarak).

create table if not exists reputation_sources (
  id           serial primary key,
  name         text unique not null,            -- 'urlhaus', 'abuseipdb', 'openphish'
  source_type  text not null default 'api',     -- 'api' | 'feed'
  reliability  numeric(3,2) not null default 0.70 check (reliability between 0 and 1),
  created_at   timestamptz not null default now()
);

insert into reputation_sources (name, source_type, reliability) values
  ('urlhaus',   'api',  0.90),
  ('abuseipdb', 'api',  0.80),
  ('openphish', 'feed', 0.85)
on conflict (name) do nothing;

-- Ham veri: kaynaktan geldiği gibi saklanır, sonradan değiştirilmez.
create table if not exists reputation_raw (
  id              bigserial primary key,
  source_id       int  not null references reputation_sources(id),
  indicator       text not null,
  indicator_type  text not null check (indicator_type in ('domain','ip','url')),
  payload         jsonb not null,
  payload_hash    text not null,                -- aynı kaydın tekrar yazılmasını engeller
  fetched_at      timestamptz not null default now(),
  unique (source_id, indicator, payload_hash)
);

create index if not exists idx_rep_raw_indicator on reputation_raw (indicator);
create index if not exists idx_rep_raw_fetched   on reputation_raw (fetched_at desc);

-- Collector çalışmalarının kaydı (hata takibi ve raporlama için)
create table if not exists reputation_collector_runs (
  id            bigserial primary key,
  source_id     int not null references reputation_sources(id),
  started_at    timestamptz not null default now(),
  finished_at   timestamptz,
  status        text not null default 'running' check (status in ('running','success','failed')),
  fetched_count int default 0,
  error_message text
);

-- Sonraki adımlar (temizleme, skor) için tablolar
create table if not exists reputation_signals (
  id              bigserial primary key,
  raw_id          bigint references reputation_raw(id),
  indicator       text not null,
  indicator_type  text not null check (indicator_type in ('domain','ip','url')),
  source_id       int  not null references reputation_sources(id),
  category        text,                         -- phishing, malware, spam, botnet ...
  confidence      numeric(4,3) check (confidence between 0 and 1),
  first_seen      timestamptz,
  last_seen       timestamptz,
  unique (indicator, source_id, category)
);

create index if not exists idx_rep_signals_indicator on reputation_signals (indicator);

create table if not exists reputation_scores (
  indicator       text primary key,
  indicator_type  text not null,
  features        jsonb,
  anomaly_flags   text[],
  risk_score      numeric(5,2),
  computed_at     timestamptz not null default now()
);

-- RLS: yazma yalnızca service_role (backend) ile; frontend sadece skorları okur.
alter table reputation_sources        enable row level security;
alter table reputation_raw            enable row level security;
alter table reputation_collector_runs enable row level security;
alter table reputation_signals        enable row level security;
alter table reputation_scores         enable row level security;

drop policy if exists "public read scores" on reputation_scores;
create policy "public read scores" on reputation_scores for select using (true);
