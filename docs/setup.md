# Kurulum ve çalıştırma

Bu depo dört analiz modülünü (Domain, Infrastructure, Behavior ve Reputation), FastAPI backend'ini ve React/Vite arayüzünü içerir.

## Gereksinimler

- Python 3.11 veya üzeri
- Node.js 20
- Supabase projesi (veritabanı kullanan uç noktalar ve kalıcı modül sonuçları için)
- DNS ve harici veri sağlayıcılarına erişebilen bir ağ

## Backend

PowerShell ile depo kökünden:

```powershell
cd backend
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

`backend/.env` içinde en azından şu değerleri ayarlayın:

- `SUPABASE_URL`: Supabase Project URL
- `SUPABASE_SERVICE_ROLE_KEY`: backend için gizli service-role anahtarı
- `API_KEY`: API istemcilerinin göndereceği güçlü anahtar
- `CORS_ORIGINS`: frontend geliştirme adresi; varsayılan örnek `http://localhost:5173`

Service-role anahtarını veya API anahtarını Git'e eklemeyin ve frontend kaynak koduna koymayın.

Backend'i başlatın:

```powershell
uvicorn app.main:app --reload --port 8000
```

Swagger UI: http://localhost:8000/docs

## Supabase migration'ları

Yeni ve boş bir veritabanında `database/migrations/001_*.sql` dosyasından `015_*.sql` dosyasına kadar migration'ları numara sırasıyla bir kez uygulayın. Alternatif olarak, boş veritabanında `database/all_migrations.sql` dosyasını tek seferde çalıştırabilirsiniz.

Daha önce migration uygulanmış bir veritabanında birleşik dosyanın tamamını yeniden çalıştırmayın. Önce mevcut şemayı kontrol edin ve yalnızca uygulanmamış migration'ları sırayla çalıştırın. Güncel envanter ve her migration'ın etkisi için [database reference](database.md) dosyasına bakın.

Backend klasöründeyken bağlantı ve tablo erişimini kontrol edin:

```powershell
python -m scripts.check_db
```

Daha kapsamlı doğrulama (Supabase, gerçek DNS/Team Cymru erişimi ve testler):

```powershell
python -m scripts.verify_setup --domain github.com
```

`verify_setup` gerçek ağ ve yapılandırılmış veritabanına erişir; bağlantı bilgileri yoksa ilgili kontroller atlanır veya hata raporlanır. Yalnızca otomatik testleri çalıştırmak için depo kökünde `pytest tests -v` kullanın.

## Frontend

Yeni bir terminalde depo kökünden:

```powershell
cd frontend
npm ci
Copy-Item .env.example .env.local
```

`frontend/.env.local` içindeki `ITI_API_KEY` değerini backend'deki `API_KEY` ile eşleştirin. `VITE_` öneki kullanmayın; geliştirme proxy'si anahtarı backend isteğine ekler.

```powershell
npm run dev
npm test
npm run build
```

Vite geliştirme sunucusu varsayılan olarak http://localhost:5173 adresinde çalışır.

## API kullanımı

Tüm korumalı isteklerde `X-API-Key` başlığı gerekir. Infrastructure API'si, Domain ve Behavior uç noktaları ve Reputation analiz uç noktaları ayrı ayrı kullanılabilir. Dört modülü aynı hedefte çalıştıran ortak uç nokta:

```http
POST /api/assessments
Content-Type: application/json
X-API-Key: <API_KEY>

{"target": "https://example.com"}
```

Ortak assessment sözleşmesi, modül çalışma durumları ve henüz tamamlanmamış kalıcı geçmiş/skor kapsamı için [assessment contract](assessment-contract.md) dosyasına bakın.

## Testler

GitHub Actions, her PR ve `main` push'unda şu kontrolleri çalıştırır:

- Python 3.11 ve 3.12: `pytest tests -v`
- Node.js 20: frontend testleri ve üretim derlemesi

CI testleri harici Supabase hesabına veya canlı veri sağlayıcılarına bağlanmaz. Canlı kabul testi, gerçek ortam değişkenleri ve hedefler tanımlanarak ayrıca yapılmalıdır.
