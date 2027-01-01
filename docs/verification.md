# Kurulum ve gerçek ortam doğrulaması

Bu rehber, Infrastructure modülünü gerçek DNS/Team Cymru verisi ve yapılandırılmış Supabase üzerinde doğrulamak içindir. Otomatik CI testlerinden farklı olarak burada gerçek ağ ve veritabanı erişimi kullanılır.

## 1. Backend ortamı

Depo kökünden:

```powershell
cd backend
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

`backend/.env` dosyasına Supabase Project URL'ini, gizli `service_role` anahtarını ve güçlü bir `API_KEY` girin. Service-role anahtarını frontend'e veya Git'e koymayın.

## 2. Veritabanı şeması

Boş Supabase veritabanında `database/migrations/001_*.sql` ile `018_*.sql` arasındaki migration'ları sırayla uygulayın. İsterseniz boş veritabanında `database/all_migrations.sql` dosyasını bir kez çalıştırabilirsiniz.

Önceden migration uygulanmış veritabanında birleşik SQL dosyasının tamamını yeniden çalıştırmayın. Mevcut şemayı [database reference](database.md) ile karşılaştırıp yalnızca eksik migration'ları sırayla uygulayın.

## 3. Şema ve bağlantı kontrolü

Backend klasöründeyken:

```powershell
python -m scripts.check_db
```

Bu kontrol ortak tabloları, Behavior sonuç tablosunu ve kaynak kayıtlarını denetler. Ayrıntılı kontrol:

```powershell
python -m scripts.verify_setup --domain github.com
```

Bu komut ortam/paketleri, Supabase tablolarını ve beklenen kolonları, canlı DNS/Team Cymru akışını, analiz/skor/kanıt üretimini ve testleri kontrol eder.

Seçenekler:
- `--skip-tests`: pytest çalıştırmasını atlar.
- `--skip-db`: Supabase denetimini atlar.
- `--skip-network`: gerçek DNS/Team Cymru boru hattını atlar.
- `--domain example.org`: canlı doğrulama hedefini değiştirir.

## 4. Gerçek veriyle kayıt

```powershell
python -m scripts.collect_domain github.com
python -m scripts.collect_domain github.com --save
```

İlk komut Infrastructure verisini toplar ve analizi terminale yazar. `--save` seçeneği analiz, feature, bulgu, kanıt ve skor kayıtlarını yapılandırılmış Supabase veritabanına yazar. Aynı domain'i daha sonra tekrar kaydetmek geçmiş karşılaştırmasını da çalıştırır.

## 5. API doğrulaması

İlk terminalde, backend klasöründe:

```powershell
uvicorn app.main:app --reload --port 8000
```

İkinci terminalde, yine backend klasöründe:

```powershell
python -m scripts.api_smoke --domain github.com
```

Bu smoke test Infrastructure API'sini gerçek backend ve yapılandırılmış Supabase üzerinden doğrular. Ortak dört-modül akışı ve modül durumları için `POST /api/assessments` uç noktasını `X-API-Key` başlığıyla çağırın; ayrıntılar [assessment contract](assessment-contract.md) içinde.

## 6. Sık karşılaşılan durumlar

| Belirti | Olası neden / çözüm |
|---|---|
| `SUPABASE_URL` veya service-role eksik | `backend/.env` dosyasını kontrol edin. |
| Tablolar veya kolonlar eksik | Migration 001–018'in doğru sırada uygulandığını doğrulayın; mevcut DB'de tüm birleşik dosyayı tekrar çalıştırmayın. |
| `Team Cymru ASN: 0/N IP` | DNS TXT sorguları ağ/ISP tarafından engelleniyor olabilir; `DNS_NAMESERVERS=1.1.1.1,8.8.8.8` deneyin. |
| DNS `nxdomain` veya adres yok | Farklı bir canlı domain ile tekrar deneyin; domain'in DNS kayıtlarını kontrol edin. |
| API 401 | `API_KEY` ve istemcideki `X-API-Key` değerlerini kontrol edin. |
| API 503 / database unhealthy | Supabase bağlantısını, tablo erişimini ve migration'ları kontrol edin. |
| Paket kurulumu başarısız | Python 3.11+ ve internet bağlantısını doğrulayın. |

CI otomatik testleri gerçek Supabase veya canlı ağ kullanmaz. Canlı ortam doğrulamasının sonucu, testin çalıştırıldığı makinenin ağ erişimine ve Supabase yapılandırmasına bağlıdır.
