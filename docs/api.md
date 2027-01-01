# Infrastructure Analysis API

Temel adres: `http://localhost:8000` · Etkileşimli doküman (Swagger): `/docs` · Tüm yollar `/api/infrastructure` altındadır (health hariç).

## Kimlik doğrulama
Her istekte `X-API-Key` başlığı gerekir (değer: `backend/.env` içindeki `API_KEY`).
- Anahtar yok → `401 missing_api_key`; yanlış → `401 invalid_api_key` (sabit zamanlı karşılaştırma).
- Sunucuda `API_KEY` tanımlı değilse **tüm istekler `503 authentication_not_configured`** ile reddedilir (başarısız-kapalı; açık erişim yoktur).
- Anahtar üretmek için: `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
- `GET /health` herkese açıktır (gizli bilgi içermez); `GET /health/db` anahtar ister.

> **Frontend uyarısı:** Tarayıcıya gömülen bir API anahtarı herkes tarafından okunabilir. Geliştirme/demo için anahtar,
> tarayıcıya hiç gönderilmeden Vite proxy'si tarafından eklenir (Aşama 11). Gerçek dağıtımda kullanıcı girişi (ör. Supabase Auth/JWT)
> veya bir backend-for-frontend gerekir; bu, ortak sistemin kimlik doğrulama kararıyla birleştirilmelidir.

## Akış (asenkron)
1. `POST /api/infrastructure/analyze` → `202 Accepted` + `analysis_id` (analiz arka planda başlar).
2. `GET /api/infrastructure/analyses/{id}` ile `status` = `completed` veya `failed` olana kadar yoklayın (`pending` → `running` → …).
3. Sonuç alt kaynaklarını okuyun: `findings`, `evidence`, `network`, `module-result`.

Aynı domain için son `INFLIGHT_REUSE_MINUTES` (5) dakika içinde aktif bir analiz varsa yenisi başlatılmaz: `202` + `reused: true` ve mevcut `analysis_id` döner.
Aktif (pending/running) analiz sayısı `MAX_CONCURRENT_ANALYSES` (5) sınırına ulaştıysa `429 too_many_active_analyses` + `Retry-After`.
`ANALYSIS_STALE_MINUTES` (15) dakikadan eski pending/running kayıtlar (çökmüş olabilir) aktif sayılmaz.

## Endpoint'ler
| Yöntem | Yol | Açıklama | Başarı |
|---|---|---|---|
| POST | `/analyze` | Gövde: `{"domain": "example.com"}`. Domain doğrulanır/normalleştirilir | 202 |
| GET | `/analyses` | Geçmiş. `?domain=`, `?limit=` (1–100, varsayılan 20) | 200 |
| GET | `/analyses/{id}` | Durum, Risk/Confidence, özet, veri kalitesi. `?include=breakdown,features` | 200 |
| GET | `/analyses/{id}/findings` | Bulgular. `?severity=`, `?category=`, `?anomalies_only=true` | 200 |
| GET | `/analyses/{id}/evidence` | Kanıtlar + kaynak kullanım özeti. `?finding_id=`, `?source=dns\|team_cymru_dns\|analysis_history` | 200 |
| GET | `/analyses/{id}/network` | IP'ler ve ASN bilgileri | 200 |
| GET | `/analyses/{id}/module-result` | Ortak sistem sözleşmesi (`ModuleResult`) | 200 |

`findings`, `evidence`, `network`, `module-result` analiz bitmeden `409 analysis_not_ready` döner (`Retry-After: 2`).

## Skorlar (`GET /analyses/{id}`)
```json
{ "risk": {"score": 10.0, "level": "low", "assessment_status": "assessed"},
  "confidence": {"score": 100.0, "level": "high"} }
```
- İkisi de 0–100'dür ve **birbirinden bağımsızdır** (`docs/scoring.md`).
- `risk.score = null` "güvenli" demek **değildir**: analiz henüz bitmemiş veya değerlendirilecek altyapı gözlemi yoktur (`assessment_status = not_assessable`, `level = not_assessed`).
- `status = failed` olsa bile (ör. DNS hatası) elde edilen kısmi sonuçlar kaydedilmiş olabilir; `error_message` nedeni genel biçimde söyler.

## Hata biçimi
Tüm hatalar aynı zarfla döner:
```json
{ "error": { "code": "invalid_domain", "message": "...", "details": null } }
```
| Kod | HTTP | Anlam |
|---|---|---|
| `missing_api_key` / `invalid_api_key` | 401 | Anahtar yok / yanlış |
| `authentication_not_configured` | 503 | Sunucuda `API_KEY` yok |
| `database_not_configured` / `database_unhealthy` | 503 | Supabase yapılandırılmamış / tablolar eksik |
| `invalid_domain` | 422 | Domain geçersiz (URL, IP, tek etiket, geçersiz karakter…) |
| `validation_error` | 422 | Gövde/sorgu parametresi geçersiz (`details` içinde alan listesi) |
| `invalid_include` | 422 | `include` değeri geçersiz |
| `analysis_not_found` | 404 | Analiz yok |
| `analysis_not_ready` | 409 | Analiz henüz bitmedi |
| `too_many_active_analyses` | 429 | Kapasite dolu |
| `internal_error` | 500 | Beklenmeyen hata (ayrıntı yalnızca sunucu günlüğünde) |

## Örnekler
PowerShell:
```powershell
$h = @{ "X-API-Key" = "<API_KEY>" }
$r = Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/infrastructure/analyze -Headers $h `
       -ContentType "application/json" -Body '{"domain":"github.com"}'
Invoke-RestMethod -Uri "http://localhost:8000$($r.links.self)" -Headers $h
Invoke-RestMethod -Uri "http://localhost:8000$($r.links.findings)?severity=low" -Headers $h
```
curl:
```bash
curl -s -X POST http://localhost:8000/api/infrastructure/analyze -H "X-API-Key: $API_KEY" \
     -H "Content-Type: application/json" -d '{"domain":"github.com"}'
curl -s "http://localhost:8000/api/infrastructure/analyses/<id>/evidence" -H "X-API-Key: $API_KEY"
```

## Veri notları
- `network[].asn.registry_country_code` registry kaydındaki ülkedir; **IP'nin fiziksel konumu değildir**.
- Bulgular ve kanıtlar `docs/rules.md` ve `docs/evidence.md` ile uyumludur; her bulgu en az bir kanıta bağlıdır.
- `module-result` içindeki `risk_score` ve `confidence_score` ayrı alanlardır; ortak Trust Engine bunları birleştirmeden ayrı ele almalıdır.

## Çalıştırma ve doğrulama
```powershell
uvicorn app.main:app --reload --port 8000        # sunucu
python -m scripts.api_smoke --domain github.com   # başka terminalde: uçtan uca API duman testi
pytest tests/test_api.py                          # HTTP katmanı testleri
```


## Reputation geçmişi

- `POST /api/reputation/analyze`: Reputation analizini çalıştırır. Supabase yapılandırılmışsa sonuç güvenli snapshot olarak `reputation_results` tablosuna yazılır. Kayıt başarısızsa analiz sonucu korunur ve `persistence_status=failed` döner.
- `GET /api/reputation/history?limit=20&target=example.com`: son sonuçları listeler. `target` isteğe bağlıdır; verilirse domain, IP veya HTTP(S) URL host'una göre filtreler ve her kaydı aynı hedefin bir önceki sonucu ile karşılaştırır.
- Hedefe göre karşılaştırma yalnızca ardışık iki kayıt da başarılı toplama, risk skoru mevcut ve aynı `rules_version` + `score_model_version` değerlerinde ise sayısal risk/confidence farkı üretir. Fark pozitifse risk yükselmiştir. İlk kayıt `no_baseline`, kısmi/başarısız veri `insufficient_data`, sürüm değişikliği `version_mismatch` olarak işaretlenir. Hedef filtresi olmadan listeleme karşılaştırma yapmaz (`not_requested`).
- `GET /api/reputation/analyses/{analysis_id}`: saklanan analizin güvenli ayrıntısını getirir.
- Reputation geçmişi sağlayıcı ham yanıtlarını, API anahtarlarını veya URL yolu/query/fragment bölümlerini saklamaz.
