-- 006: Başlangıç kaynakları. ASN kaynağı Aşama 3'te, kullanım şartları kontrol edildikten sonra eklenecek.
insert into public.evidence_sources (code, name, description, requires_api_key)
values ('dns', 'DNS Resolver', 'Domain için A/AAAA kayıtları (dnspython ile sistem/yapılandırılmış çözümleyici).', false)
on conflict (code) do nothing;
