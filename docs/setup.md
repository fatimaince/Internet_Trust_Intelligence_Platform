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
Supabase'de `007_asn_record_extensions.sql` ve `008_seed_team_cymru_source.sql` dosyalarını çalıştırın (001–006'yı zaten çalıştırdıysanız yalnızca bu ikisi gerekir), sonra:
```
python -m scripts.check_db
python -m scripts.collect_domain example.com            # sadece sorgular ve ekrana yazar
python -m scripts.collect_domain example.com --save     # Supabase'e de yazar
```
