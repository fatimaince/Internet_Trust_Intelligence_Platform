# Docker ile dağıtım

Bu Compose profili React/Vite arayüzünü Nginx üzerinden, FastAPI backend'i ayrı bir container olarak çalıştırır. Nginx aynı origin altında `/api` ve `/health` yollarını backend'e iletir. API anahtarı tarayıcıya veya frontend bundle'ına gönderilmez; iki container'a da salt-okunur Docker secret olarak verilir.

## Gereksinimler

- Docker Engine ve Docker Compose v2
- Supabase projesi ve uygulanmış veritabanı migration'ları
- Kullanılacak Reputation sağlayıcılarının API anahtarları

## İlk kurulum

1. Backend ortam dosyasını hazırlayın:

```bash
cp backend/.env.example backend/.env
```

`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` ve kullanılacak Reputation sağlayıcı anahtarlarını `backend/.env` içine girin. Compose profilinde API anahtarı ayrıca secret dosyasından yüklenir; aynı anahtarı `backend/.env` içinde tutmanız gerekmez.

2. Compose secret dosyasını oluşturun:

```bash
mkdir -p secrets
python -c "import secrets; print(secrets.token_urlsafe(48))" > secrets/api_key.txt
```

Bu dosya Git tarafından yok sayılır. Aynı API anahtarı backend entrypoint'inde FastAPI sürecine aktarılır ve Nginx tarafından yalnızca backend'e yapılan sunucu tarafı proxy isteklerinde kullanılır. Frontend JavaScript'e, Vite build değişkenlerine veya tarayıcı storage alanına konulmaz. Ayrıntı için [secrets README](../secrets/README.md) dosyasına bakın.

3. Supabase SQL Editor veya kontrollü migration aracılığıyla `database/migrations/001`–`019` dosyalarını sırayla uygulayın. `database/all_migrations.sql` aynı sıralı zincirin birleştirilmiş halidir. Migration'ları dolu bir veritabanında tekrar tekrar baştan çalıştırmayın.

4. Proje kökünde çalıştırın:

```bash
docker compose config
docker compose up --build -d
docker compose ps
docker compose logs -f api web
```

Arayüz varsayılan olarak `http://localhost:8080` adresinde açılır. Host portunu değiştirmek için `FRONTEND_PORT` ortam değişkenini ayarlayın. Backend 8000 portunu host'a yayınlamaz; yalnızca Compose ağı içinden Nginx erişebilir.

## Sağlık ve doğrulama

- `GET /health` API anahtarı gerektirmeyen, yalnızca servis canlılığını gösteren endpoint'tir.
- `GET /health/db` API anahtarı ister ve Supabase tablo/RPC erişimini kontrol eder. Nginx bu isteğe anahtarı server-side secret'tan ekler.
- Başlangıç doğrulaması:

```bash
curl -fsS http://localhost:8080/health
curl -fsS -H "X-API-Key: $(cat secrets/api_key.txt)" http://localhost:8080/health/db
```

- GitHub Actions backend/frontend testlerine ek olarak PostgreSQL 16 üzerinde bütün migration zincirini uygular ve assessment admission/lease ve Infrastructure collection envelope SQL smoke testini çalıştırır. Docker CI job'u da iki image'ı kurup Compose stack'ini ayağa kaldırır ve Nginx'in protected endpoint'e API anahtarını eklediğini kontrol eder.

## Kalıcılık ve operasyon

- `backend_data` named volume'u `backend/data` altındaki doğrudan CLI/legacy `save_json` dışa aktarımlarını container yeniden oluşturulsa da korur. Infrastructure API akışı artık collection envelope kayıtlarını Supabase `collection_envelopes` tablosunda tutar; bu akışta yerel JSON dosyası kullanılmaz. Supabase yedeklemesinin yerine geçmez; yerel CLI çıktıları gerekiyorsa volume ayrıca yedeklenmeli ve retention süresi belirlenmelidir.
- Docker logları için json-file döndürme sınırı container başına 10 MB × 3 dosyadır. Harici log/metric/alert sistemi ayrıca yapılandırılmalıdır.
- PostgreSQL tabanlı assessment admission ve Infrastructure collection envelope deposu worker'lar arasında ortaktır. Bu değişiklik yerel envelope dosyası paylaşımı zorunluluğunu kaldırır; ancak çoklu worker/replica ölçeklemesi için ayrıca yük, eşzamanlılık ve bağlantı havuzu testleri yapılmalıdır. Varsayılan Compose komutu mevcut tek-worker yapılandırmasını kullanmaya devam eder.
- TLS/HTTPS'i Nginx container'ının önündeki load balancer veya reverse proxy katmanında sonlandırın.
- `backend/.env` ve `secrets/api_key.txt` dosyalarına yalnızca gerekli kişiler erişebilmeli. Gerçek üretimde Docker host secret dosyası yerine merkezi secret manager kullanın.
- Supabase service-role anahtarı yalnızca backend container'ındadır. Nginx'e yalnızca genel API anahtarı verilir; service-role anahtarı frontend veya web container'a aktarılmaz.
- API anahtarı tek ortak servis anahtarıdır. Kullanıcı/tenant sahipliği ve geçmiş izolasyonu için Supabase Auth/JWT veya backend-for-frontend entegrasyonu ayrıca gereklidir.
- PostgreSQL migration'ları Compose başlangıcında otomatik uygulanmaz; şema değişikliklerini kontrollü release adımı olarak yürütün.
- Trust Engine v1 eşit ağırlıkları henüz temsilî etiketli veriyle kalibre edilmemiştir. Üretim kararlarında bu sınırlamayı dikkate alın.

## Güncelleme ve kapatma

```bash
docker compose up --build -d
docker compose logs -f api web
docker compose down
```

`docker compose down -v` komutu `backend_data` volume'unu da siler; envelope geçmişini kaybetmemek için üretimde bu komutu kullanmayın.
