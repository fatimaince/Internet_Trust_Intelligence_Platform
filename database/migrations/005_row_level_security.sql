-- 005: Erişim politikaları
-- Karar: Tüm veri erişimi FastAPI backend üzerinden yapılır. Backend service_role anahtarını kullanır
-- (RLS'i atlar). Tarayıcıdan doğrudan Supabase erişimi KAPALIDIR: RLS açık, anon/authenticated için
-- politika yok => varsayılan olarak reddedilir. İleride kullanıcı bazlı erişim gerekirse politika eklenir.

alter table public.evidence_sources        enable row level security;
alter table public.analyses                enable row level security;
alter table public.ip_addresses            enable row level security;
alter table public.asn_records             enable row level security;
alter table public.infrastructure_features enable row level security;
alter table public.collection_errors       enable row level security;
alter table public.findings                enable row level security;
alter table public.evidence                enable row level security;

revoke all on public.evidence_sources        from anon, authenticated;
revoke all on public.analyses                from anon, authenticated;
revoke all on public.ip_addresses            from anon, authenticated;
revoke all on public.asn_records             from anon, authenticated;
revoke all on public.infrastructure_features from anon, authenticated;
revoke all on public.collection_errors       from anon, authenticated;
revoke all on public.findings                from anon, authenticated;
revoke all on public.evidence                from anon, authenticated;
