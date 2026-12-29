> **Hızlı başlangıç ve doğrulama için önce `docs/verification.md` (Aşama 0) dosyasına bakın.**

# Kurulum (Windows / VS Code)

## Backend
```powershell
cd backend
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
copy .env.example .env      # sonra .env içini doldurun
pytest
uvicorn app.main:app --reload --port 8000
```
macOS/Linux: `python3 -m venv .venv && source .venv/bin/activate`, `cp .env.example .env`.
Swagger: http://localhost:8000/docs

## Frontend
```powershell
cd frontend
npm install
npm run dev        # http://localhost:5173
npm test
```

## Supabase (Aşama 2)
1. https://supabase.com üzerinde yeni proje oluşturun.
2. **Project Settings > API**: `Project URL` ve `service_role` anahtarını `backend/.env` içindeki `SUPABASE_URL` ve `SUPABASE_SERVICE_ROLE_KEY` alanlarına yazın. **service_role anahtarı gizlidir: Git'e eklemeyin, frontend'e koymayın, paylaşmayın.**
3. **SQL Editor** açın; `database/migrations/001...006` dosyalarını sırayla (veya `all_migrations.sql`) yapıştırıp çalıştırın.
4. Doğrulama (backend klasöründe, sanal ortam açıkken):
   ```
   python -m scripts.check_db
   pytest
   pytest tests/live -v      # gerçek Supabase testi
   ```
   Backend çalışırken: http://localhost:8000/health/db

## Aşama 3: gerçek veri toplama testi
Supabase'de `007, 008, 009, 010, 011 ve 012 numaralı migration dosyalarını sırayla çalıştırın (001–006'yı zaten çalıştırdıysanız yalnızca bunlar gerekir), sonra:
```
python -m scripts.check_db
python -m scripts.collect_domain example.com            # sadece sorgular ve ekrana yazar
python -m scripts.collect_domain example.com --save     # Supabase'e de yazar
```

## Aşama 5: feature'lar
`python -m scripts.collect_domain example.com` çıktısı artık `cleaned` ve `features` bölümlerini içerir; `--save` ile feature'lar `infrastructure_features` tablosuna da yazılır (yeni migration gerekmez).
Şema değişirse: `python -m scripts.generate_feature_docs` ile `docs/features.md` yeniden üretilir.

## Aşama 6: analiz
`python -m scripts.collect_domain example.com` çıktısına `analysis` (bulgular) eklenir; `--save` bulguları `findings` tablosuna da yazar (migration 010 gerekir).
Kural tablosunu yenilemek için: `python -m scripts.generate_rule_docs`.

## Aşama 7: anomali tespiti
Yeni migration gerekmez (migration 010'daki `findings.category` zaten `anomaly` değerini kabul eder).
Supabase yapılandırılmışsa `collect_domain` aynı domain'in önceki analizlerini otomatik okur; okunamazsa uyarı verip anomali adımını atlar. Karşılaştırmayı kapatmak için `--no-history`.
Denemek için aynı domain'i zaman içinde birkaç kez kaydedin:
```
python -m scripts.collect_domain github.com --save
# bir süre sonra tekrar:
python -m scripts.collect_domain github.com --save
```
İlk çalıştırmada `NO_BASELINE` (info) görmeniz beklenir; bu bir hata değildir.

## Aşama 8: skorlar
`collect_domain` çıktısına `scores` eklenir ve son satırda özet yazılır; `--save` skorları `analyses` tablosuna (ayrı risk/confidence kolonları + `score_breakdown`) yazar. Migration 011 gerekir.
Skor dokümanını yenilemek için: `python -m scripts.generate_scoring_docs`.

## Aşama 9: kanıtlar
`collect_domain` çıktısına `evidence` ve `source_summary` eklenir; `--save` kanıtları `evidence` tablosuna bulgu ve kaynak bağlantılarıyla yazar (kaynak kayıt defterini otomatik garanti eder).
Doküman yenilemek için: `python -m scripts.generate_evidence_docs`.

## Aşama 10: API
Yeni migration gerekmez. `.env` içinde `API_KEY` tanımlayın (`python -c "import secrets; print(secrets.token_urlsafe(32))"`), sonra:
```
uvicorn app.main:app --reload --port 8000
python -m scripts.api_smoke --domain github.com      # başka terminalde
pytest tests/test_api.py
```

## Aşama 11: frontend
```
cd frontend
copy .env.example .env        # API_KEY'i backend/.env ile aynı yapın
npm install
npm run dev                    # http://localhost:5173
```
Ayrıntılar: `docs/frontend.md`.
