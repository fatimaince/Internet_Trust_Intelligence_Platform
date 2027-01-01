# Docker ile dağıtım

Bu dağıtım profili React/Vite arayüzünü Nginx üzerinden, FastAPI backend'i ayrı bir container olarak çalıştırır. Nginx aynı origin altında `/api` ve `/health` yollarını backend'e iletir; API anahtarı frontend bundle'ına eklenmez.

## Gereksinimler

- Docker Engine
- Docker Compose v2
- Supabase projesi ve uygulanmış veritabanı migration'ları
- Reputation sağlayıcı API anahtarları (kullanılacak sağlayıcılara göre)

## Kurulum

1. `backend/.env.example` dosyasını `backend/.env` olarak kopyalayın.
2. `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` ve güçlü/benzersiz `API_KEY` değerlerini girin. İhtiyaç duyulan Reputation sağlayıcı anahtarlarını da ekleyin. Secret değerlerini Docker image içine veya Git'e koymayın.
3. Supabase SQL Editor veya kontrollü migration aracılığıyla `database/migrations/001`–`018` dosyalarını sırayla uygulayın. `database/all_migrations.sql` aynı sıralı zincirin birleştirilmiş halidir. Migration'ları çalışan ve dolu bir veritabanında tekrar tekrar baştan çalıştırmayın.
4. Proje kökünde çalıştırın:

```bash
docker compose up --build -d
docker compose ps
docker compose logs -f api web
```

Arayüz varsayılan olarak `http://localhost:8080` adresinde açılır. Farklı host portu için `FRONTEND_PORT` ortam değişkeni kullanılabilir. Backend doğrudan host'a yayınlanmaz; web container'ı üzerinden erişilir.

## Kalıcılık ve sağlık

- `backend_data` named volume'u `backend/data` altındaki ortak envelope JSON kayıtlarını container yeniden oluşturulsa da korur. Bu volume Supabase yedeklemesinin yerine geçmez; ayrıca yedeklenmeli ve retention süresi belirlenmelidir.
- `GET /health` API anahtarı istemeyen, yalnızca servis canlılığını bildiren endpoint'tir.
- `GET /health/db` API anahtarı ister ve Supabase erişimini kontrol eder.
- Container logları için Docker'ın json-file döndürme sınırı 10 MB × 3 dosya olarak ayarlanmıştır. Harici log/metric/alert sistemi ayrıca yapılandırılmalıdır.
- Backend başlangıçta tek Uvicorn worker ile çalışır. Assessment admission PostgreSQL üzerinde worker'lar arasında ortaktır; fakat envelope dosyalarının çoklu replica paylaşımlı depolaması henüz tasarlanmadığı için backend'i birden fazla replica'ya ölçeklemeyin.

## Güvenlik notları

- TLS/HTTPS'i bu Nginx container'ının önündeki load balancer veya reverse proxy katmanında sonlandırın.
- `backend/.env` dosyasına yalnızca gerekli kişiler erişebilmeli; gerçek üretimde secret manager kullanın.
- Supabase service-role anahtarı yalnızca backend container'ında bulunur. Tarayıcıya, Nginx statik dosyalarına veya Vite build argümanlarına aktarılmaz.
- API anahtarı tek ortak servis anahtarıdır. Kullanıcı/tenant sahipliği ve kullanıcı bazlı geçmiş izolasyonu için Supabase Auth/JWT veya backend-for-frontend entegrasyonu ayrıca gereklidir.
- PostgreSQL migration'ları Compose başlangıcında otomatik uygulanmaz; şema değişiklikleri kontrollü release adımı olarak yürütülür.
- Trust Engine v1 eşit ağırlıkları henüz temsilî etiketli veriyle kalibre edilmemiştir. Üretim kararlarında bu sınırlamayı dikkate alın.

## Güncelleme ve kapatma

```bash
docker compose pull
docker compose up --build -d
docker compose down
```

`docker compose down -v` komutu `backend_data` volume'unu da siler; envelope geçmişini kaybetmemek için üretimde bu komutu kullanmayın.
