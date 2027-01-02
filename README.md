# Internet Trust Intelligence Platform

[![Tests](https://github.com/fatimaince/Internet_Trust_Intelligence_Platform/actions/workflows/tests.yml/badge.svg)](https://github.com/fatimaince/Internet_Trust_Intelligence_Platform/actions/workflows/tests.yml)

**Açıklanabilir Güven ve Risk Değerlendirme Platformu**

Internet Trust Intelligence Platform, alan adlarının (domain),
IP adreslerinin ve URL'lerin güvenilirliğini farklı veri kaynaklarından
elde edilen bilgiler aracılığıyla değerlendirmeyi amaçlayan modüler
bir yazılım projesidir.

Platform; domain kayıtları, ağ altyapısı, web davranışları ve tehdit
istihbaratı verilerini bir araya getirerek açıklanabilir ve kanıt
destekli bir risk değerlendirmesi sunmayı hedeflemektedir.

> Dört analiz modülü, mevcut Trust Engine v1, kalıcı assessment/Reputation geçmişi ve React/Vite arayüzü depoda mevcuttur. Trust Engine kalibrasyonu, canlı Supabase/sağlayıcı kabulü ve üretim dağıtım operasyonları geliştirme kapsamındadır.

---

## İçindekiler

- [Projenin Amacı](#projenin-amacı)
- [Sistem Mimarisi](#sistem-mimarisi)
- [Modüller](#modüller)
- [Kullanılan Teknolojiler](#kullanılan-teknolojiler)
- [Proje Yapısı](#proje-yapısı)
- [Ortak Veri Standardı](#ortak-veri-standardı)
- [Veri İşleme Süreci](#veri-işleme-süreci)
- [Kurulum](#kurulum)
- [Kullanım](#kullanım)
- [Testler](#testler)
- [Geliştirme Durumu](#geliştirme-durumu)
- [Güvenlik ve Etik](#güvenlik-ve-etik)
- [Katkıda Bulunma](#katkıda-bulunma)
- [Docker ile Dağıtım](docs/deployment.md)

---

## Projenin Amacı

İnternet kaynaklarının güvenilirliğini değerlendirirken tek bir
veri kaynağına bağlı kalmak, eksik veya yanıltıcı sonuçlara yol
açabilir. Bu proje, farklı kaynaklardan elde edilen bulguları
birlikte değerlendirerek daha kapsamlı bir analiz sunmayı amaçlar.

Temel hedefler:

- Farklı kaynaklardan güven ve risk göstergeleri toplamak.
- Toplanan verileri ortak bir veri standardında temsil etmek.
- Veri kalitesini artırmak ve tutarsızlıkları azaltmak.
- Analiz için anlamlı özellikler çıkarmak.
- Şüpheli durumları ve anomalileri belirlemek.
- Modül bazlı risk değerlendirmeleri gerçekleştirmek.
- Ortak bir risk skoru oluşturmak.
- Değerlendirme sonuçlarını dayandıkları kanıtlarla açıklamak.

---

## Sistem Mimarisi

Proje modüler bir mimari üzerine kurulmaktadır. Her modül kendi
veri kaynaklarını ve işleme yöntemlerini kullanarak ortak
değerlendirme sürecine katkıda bulunur.

### Hedeflenen mimari

```mermaid
flowchart TD
    A[Domain / IP / URL] --> B[Domain]
    A --> C[Infrastructure]
    A --> D[Behavior]
    A --> E[Reputation]

    B --> F[Common JSON Schema]
    C --> F
    D --> F
    E --> F

    F --> G[Data Cleaning]
    G --> H[Data Normalization]
    H --> I[Feature Engineering]
    I --> J[Risk Analysis]
    J --> K[Trust Engine]
    K --> L[Risk Score & Evidence]

    F --> M[(Supabase / PostgreSQL)]
    L --> M
    L --> N[FastAPI]
    N --> O[React Frontend]
```

Bu diyagram projenin hedef mimarisini göstermektedir.
Mevcut geliştirme durumu ilgili bölümde belirtilmiştir.

---

## Modüller

| Modül | Sorumlu | Temel görev |
|---|---|---|
| Domain | Aynur | Domain kayıtları ve sertifika analizi |
| Infrastructure | Sümeyye | Ağ ve hosting altyapısı analizi |
| Behavior | Delal | Web davranışlarının analizi |
| Reputation | Fatıma | Tehdit istihbaratı ve itibar analizi |

### Domain

Alan adının kayıt geçmişini, DNS yapılandırmasını ve sertifika
bilgilerini inceler.

**Veri kaynakları**

- RDAP
- DNS
- TLS
- Certificate Transparency

**İncelenen özellikler**

- Domain kayıt ve son kullanma tarihleri
- Domain yaşı
- DNS kayıt türleri ve sayıları
- Sertifika bilgileri
- Sertifika geçerlilik süresi
- MX ve NS kayıtlarının varlığı

**Mevcut bileşenler**

- [Data Collection](backend/modules/domain/collector.py)
- [Data Cleaning](backend/modules/domain/cleaner.py)
- [Feature Engineering](backend/modules/domain/feature_engineering.py)

### Infrastructure

Hedefin bağlı olduğu ağ altyapısının ve barındırma hizmetlerinin
incelenmesi amaçlanmaktadır.

**Mevcut veri kaynakları**

- DNS A ve AAAA kayıtları
- Team Cymru DNS arayüzü üzerinden IP-to-ASN ve prefix bilgileri

**Mevcut analiz alanları**

- IPv4/IPv6 adresleri ve ağ prefix'leri
- ASN, AS adı ve organizasyon açıklaması
- Registry ülke kodu (coğrafi konum/GeoIP olarak yorumlanmaz)
- Veri kalitesi, analiz bulguları, anomali göstergeleri, risk ve confidence skorları

[Infrastructure Module](backend/modules/infrastructure/)

### Behavior

Web sitelerinin HTTP yanıtlarını, yönlendirmelerini ve güvenlik
başlıklarını inceleyerek davranışsal göstergeler toplar.

**İncelenen özellikler**

- HTTP durum kodu
- Yanıt süresi
- HTTPS kullanımı
- Yönlendirme sayısı ve zinciri
- İçerik türü
- Sayfa başlığı
- HSTS ve CSP güvenlik başlıkları

HTTPX ve BeautifulSoup kullanılarak veri toplama ve içerik
ayrıştırma işlemleri gerçekleştirilmektedir.

[Behavior Module](backend/modules/behavior/)

### Reputation

Hedefin tehdit istihbaratı kaynaklarındaki kayıtlarını,
kara liste eşleşmelerini ve güvenlik değerlendirmelerini inceler.

#### Veri kaynakları

| Kaynak | Desteklenen hedef | API anahtarı |
|---|---|---|
| [URLhaus](https://urlhaus.abuse.ch/) | URL, Domain, IP | Gerekli |
| [VirusTotal](https://www.virustotal.com/) | URL, Domain, IP | Gerekli |
| [AlienVault OTX](https://otx.alienvault.com/) | URL, Domain, IP | Gerekli |
| [AbuseIPDB](https://www.abuseipdb.com/) | IP | Gerekli |
| [OpenPhish](https://openphish.com/) | URL, Domain, IP | Gerekmez |

#### Temel özellikler

- Hedef türünün belirlenmesi ve doğrulanması
- Kaynak uyumluluğunun kontrol edilmesi
- API anahtarı ve kota yönetimi
- Geçici hatalarda yeniden deneme
- OpenPhish önbellek yönetimi
- Farklı kaynaklardan gelen sonuçların birleştirilmesi
- Ham verilerin doğrulanması ve temizlenmesi
- Tekrarlanan kayıtların kaldırılması
- Orijinal verilerin korunması

Kaynaklar yalnızca destekledikleri hedef türleri için çalıştırılır.
Örneğin AbuseIPDB, domain ve URL sorgularında otomatik olarak
atlanır.

#### Değerlendirme sonuçları

| Verdict | Açıklama |
|---|---|
| `malicious` | Zararlı olarak işaretlenmiş |
| `suspicious` | Şüpheli bulgular mevcut |
| `harmless` | Kaynak tarafından zararsız olarak değerlendirilmiş |
| `unknown` | Değerlendirme için yeterli bilgi bulunmuyor |

> `unknown` sonucu hedefin güvenli olduğu anlamına gelmez.
> Kaynak kararları nihai platform risk skorunu temsil etmez.

#### Kaynak bazlı değerlendirme kuralları

| Kaynak | Mevcut değerlendirme yaklaşımı |
|---|---|
| URLhaus | Yalnızca birebir aynı ve hâlâ yayında olan URL için malicious sınıflandırması |
| VirusTotal | En az 3 zararlı motor için malicious, toplam 2 uyarı için suspicious; tek motor puanlanmaz |
| AlienVault OTX | Pulse kayıtları ve beyaz liste kapsamının değerlendirilmesi |
| AbuseIPDB | Skor 50 ve üstü malicious, 25–49 suspicious; daha düşük skor puanlanmaz |
| OpenPhish | Phishing listesi ile eşleşme kontrolü |

**Mevcut bileşenler**

- [Data Collection](backend/modules/reputation/collector.py)
- [Data Cleaning](backend/modules/reputation/cleaner.py)
- [Data Validation](backend/modules/reputation/raw_data.py)
- [Target Validation](backend/modules/reputation/targets.py)
- [Providers](backend/modules/reputation/providers/)
- [Kurallar, puanlama ve geçmiş](docs/reputation.md)

---

## Kullanılan Teknolojiler

### Mevcut teknolojiler

| Kategori | Teknoloji |
|---|---|
| Programlama dili | Python 3.11+ |
| HTTP iletişimi | Requests, HTTPX |
| HTML ayrıştırma | BeautifulSoup4 |
| Veri doğrulama | Pydantic |
| DNS işlemleri | dnspython |
| Domain ayrıştırma | tldextract |
| Ortam değişkenleri | python-dotenv |
| Test | Pytest |
| Sürüm kontrolü | Git, GitHub |
| Sürekli entegrasyon | GitHub Actions |

### Platform bileşenleri

| Kategori | Teknoloji |
|---|---|
| Backend API | FastAPI |
| Veritabanı | Supabase, PostgreSQL |
| Frontend | React, TypeScript, Vite |
| Backend doğrulama ve test | Pydantic, Pytest |
| Frontend test ve derleme | npm test, Vite production build |
| Sürekli entegrasyon | GitHub Actions (Python 3.11/3.12, Node.js 20, PostgreSQL 16, Docker) |

---

## Proje Yapısı

```text
Internet_Trust_Intelligence_Platform/
├── .github/
│   └── workflows/
│       └── tests.yml
│
├── backend/
│   ├── common/
│   │   └── envelope.py
│   │
│   ├── modules/
│   │   ├── domain/
│   │   │   ├── providers/
│   │   │   ├── collector.py
│   │   │   ├── cleaner.py
│   │   │   ├── feature_engineering.py
│   │   │   ├── raw_data.py
│   │   │   └── targets.py
│   │   │
│   │   ├── infrastructure/
│   │   │   └── __init__.py
│   │   │
│   │   ├── behavior/
│   │   │   ├── collector.py
│   │   │   ├── cleaner.py
│   │   │   ├── raw_data.py
│   │   │   └── targets.py
│   │   └── reputation/
│   │       ├── providers/
│   │       ├── __main__.py
│   │       ├── collector.py
│   │       ├── cleaner.py
│   │       ├── raw_data.py
│   │       └── targets.py
│   │
│   ├── .env.example
│   └── requirements.txt
│
├── tests/
│   ├── domain/
│   ├── conftest.py
│   ├── test_common_envelope.py
│   ├── test_behavior_*.py
│   └── test_reputation_*.py
│
├── .gitignore
├── CONTRIBUTING.md
└── README.md
```

Yukarıdaki yapı temel bileşenleri göstermektedir.

| Dizin | Açıklama |
|---|---|
| `backend/common/` | Ortak veri modelleri ve yardımcı fonksiyonlar |
| `backend/modules/` | Bağımsız analiz modülleri |
| `providers/` | Harici veri kaynaklarına ait sınıflar |
| `tests/` | Otomatik testler |
| `.github/workflows/` | Sürekli entegrasyon yapılandırmaları |

---

## Ortak Veri Standardı

### Common JSON Schema v1.0

Modüller arasındaki veri bütünlüğünü sağlamak amacıyla ortak
bir veri modeli oluşturulmuştur.

Ortak kayıt standardı Pydantic kullanılarak tanımlanmıştır.

[CollectionEnvelope Model](backend/common/envelope.py)

### Örnek JSON kaydı

Aşağıdaki kayıt temsili bir Reputation çıktısıdır.

```json
{
    "schema_version": "1.0",
    "collection_id": "31d08459-9d87-4ded-88ee-1793be96c050",
    "assessment_id": "5aafabb0-22e1-43b7-b07f-45726a05132c",
    "module": "reputation",
    "target": "example.com",
    "sources": [
        "openphish"
    ],
    "collected_at": "2026-12-25T09:00:00Z",
    "collection_status": "success",
    "raw_data": {
        "indicators": [
            {
                "provider": "openphish",
                "verdict": "unknown",
                "threat_type": null,
                "reference": "https://openphish.com/feed.txt"
            }
        ],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": []
    },
    "normalized_data": null,
    "analysis_result": null,
    "error": null
}
```

### Alan açıklamaları

| Alan | Açıklama |
|---|---|
| `schema_version` | Ortak veri standardının sürümü |
| `collection_id` | Her kayıt için benzersiz UUID |
| `assessment_id` | Aynı değerlendirmeye ait sonuçları ilişkilendiren UUID |
| `module` | Veriyi oluşturan modül |
| `target` | Analiz edilen hedef |
| `sources` | Veri alınan kaynaklar |
| `collected_at` | UTC formatında veri toplama zamanı |
| `collection_status` | Veri toplama durumu |
| `raw_data` | Modüle özgü ham veriler |
| `normalized_data` | Normalizasyon sonuçları için ayrılan alan |
| `analysis_result` | Analiz sonuçları için ayrılan alan |
| `error` | Hata açıklaması |

Mevcut veri toplama şemasında `normalized_data` ve
`analysis_result` alanları `null` olarak tutulmaktadır.

### Veri toplama durumları

| Durum | Açıklama |
|---|---|
| `success` | Veri toplama başarıyla tamamlandı |
| `partial` | Verilerin yalnızca bir kısmı elde edildi |
| `failed` | Veri toplama başarısız oldu |

Veri toplama durumunun başarılı olması, hedefin güvenli olduğu
anlamına gelmez.

---

## Veri İşleme Süreci

| Aşama | Açıklama |
|---|---|
| Data Collection | Farklı kaynaklardan ham verilerin toplanması |
| Data Validation | Veri türlerinin ve şema uyumluluğunun kontrol edilmesi |
| Data Cleaning | Boş, tekrarlanan ve tutarsız kayıtların düzenlenmesi |
| Data Normalization | Verilerin karşılaştırılabilir biçime dönüştürülmesi |
| Feature Engineering | Analizde kullanılacak özelliklerin çıkarılması |
| Risk Analysis | Güven ve risk göstergelerinin değerlendirilmesi |
| Anomaly Detection | Anormal durumların belirlenmesi |
| Risk Scoring | Risk göstergelerinin sayısal olarak değerlendirilmesi |
| Evidence Generation | Sonuçların dayandığı kanıtların oluşturulması |
| Trust Engine | Modül sonuçlarının ortak değerlendirmede birleştirilmesi |

Veri temizleme ve özellik çıkarma işlemleri sırasında orijinal
ham verilerin korunması esas alınmaktadır.

---

## Kurulum

### Gereksinimler

- Python 3.11 veya üzeri
- Git

### Repository'yi klonlama

```bash
git clone https://github.com/fatimaince/Internet_Trust_Intelligence_Platform.git
cd Internet_Trust_Intelligence_Platform
cd backend
```

### Sanal ortam oluşturma

```bash
python -m venv .venv
```

### Sanal ortamı etkinleştirme

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Linux / macOS:

```bash
source .venv/bin/activate
```

### Bağımlılıkları yükleme

```bash
python -m pip install -r requirements.txt
```

### API anahtarları

İlk kurulumda `backend/.env.example` dosyasını `.env` adıyla
kopyalayın. Mevcut bir `.env` dosyanız varsa üzerine yazmayın.

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Linux / macOS:

```bash
cp .env.example .env
```

Gerekli ortam değişkenleri:

```dotenv
URLHAUS_AUTH_KEY=
VIRUSTOTAL_API_KEY=
OTX_API_KEY=
ABUSEIPDB_API_KEY=
```

| API anahtarı | Servis |
|---|---|
| URLHAUS_AUTH_KEY | [abuse.ch](https://auth.abuse.ch/) |
| VIRUSTOTAL_API_KEY | [VirusTotal](https://www.virustotal.com/) |
| OTX_API_KEY | [AlienVault OTX](https://otx.alienvault.com/) |
| ABUSEIPDB_API_KEY | [AbuseIPDB](https://www.abuseipdb.com/) |

OpenPhish API anahtarı gerektirmez.

---

## Kullanım

### Reputation modülü

Aşağıdaki komutlar sanal ortam etkin durumdayken
`backend/` klasöründen çalıştırılmalıdır.

#### Tek hedef

```bash
python -m modules.reputation example.com
```

#### Birden fazla hedef

```bash
python -m modules.reputation example.com 8.8.8.8 https://example.com/login
```

#### Dosyadan hedef okuma

```bash
python -m modules.reputation --file hedefler.txt
```

Dosyada her satıra bir hedef yazılmalıdır.

#### Belirli kaynakları kullanma

```bash
python -m modules.reputation example.com --only openphish,urlhaus
```

#### API anahtarı olmadan çalıştırma

```bash
python -m modules.reputation example.com --only openphish
```

#### Assessment ID ile çalıştırma

```bash
python -m modules.reputation example.com --assessment-id 5aafabb0-22e1-43b7-b07f-45726a05132c
```

#### Yardım

```bash
python -m modules.reputation --help
```

### Çıktılar

Reputation modülünün ürettiği ham veri kayıtları varsayılan
olarak aşağıdaki dizinde saklanır.

```text
backend/data/reputation/<collection_id>.json
```

Veri temizleme işlemi bağımsız bir fonksiyon olarak
sunulmaktadır. Komut satırı uygulaması ham veriyi kaydeder.

---

## Testler

Projede otomatik testler için Pytest kullanılmaktadır.

Test komutları proje kök klasöründen çalıştırılmalıdır.

### Tüm testler

```bash
python -m pytest tests/ -q
```

### Modül bazlı testler

```bash
python -m pytest tests/domain/ -v
python -m pytest tests/ -k behavior -v
python -m pytest tests/ -k reputation -v
```

### Ortak veri standardı testleri

```bash
python -m pytest tests/test_common_envelope.py -v
```

### Test kapsamı

- Ortak JSON şeması
- Veri doğrulama
- Hedef ayrıştırma
- API yanıtlarının işlenmesi
- Hata yönetimi
- Veri temizleme
- Feature engineering
- Regression testleri
- Veri işleme akışı

GitHub Actions üzerinden Python 3.11 ve 3.12 ortamlarında
otomatik testler çalıştırılmaktadır.

[GitHub Actions sonuçlarını görüntüle](https://github.com/fatimaince/Internet_Trust_Intelligence_Platform/actions)

---

## Geliştirme Durumu

| Bileşen | Mevcut durum |
|---|---|
| Domain | Veri toplama, temizleme, feature çıkarımı, analiz, skor, anomali, kanıt, veritabanı ve API akışları mevcut. |
| Infrastructure | DNS ve Team Cymru toplama, temizleme, feature, kural/anomali analizi, risk-confidence skoru, kanıt, Supabase ve API akışları mevcut. |
| Behavior | HTTP gözlemi, normalizasyon, feature/rule analizi, risk skoru ve `behavior_results` kaydı mevcut. |
| Reputation | Sağlayıcı toplama, analiz, kanıt, risk-confidence skoru ve güvenli Supabase sonuç geçmişi mevcut. |
| Trust Engine | Dört modül eksiksizse eşit ağırlıklı trust/risk skoru, en az üç modülün riski varsa geçici skor üretir. Reputation riski 60 ve üstüyse ortak risk onun altına düşmez; daha az sonuçta `not_assessable` döndürür. |
| Ortak assessment | `POST /api/assessments` dört modülü eşzamanlı çalıştırır, güvenli snapshot kaydeder ve geçmiş/listeleme/detay API'lerini sunar. Admission/idempotency PostgreSQL üzerinden worker'lar arasında ortaktır. |
| Veritabanı | `database/migrations/001`–`020` ortak ve modül tablolarını tanımlar; 020 ortak `collection_envelopes` tablosunu ekler. |
| Frontend | React/Vite arayüzü depoda bulunur; CI testleri ve production build çalıştırır. |
| Otomatik doğrulama | Python 3.11/3.12 testleri ile Node.js 20 frontend test/build kontrolleri CI'da çalışır. |

### Henüz tamamlanmayan işler

- [ ] Trust Engine v1 eşit ağırlıklarının etiketli veri kümesiyle kalibrasyonu ve doğrulama raporu.
- [ ] Assessment geçmişi için kullanıcı/tenant sahipliği ve satır düzeyi erişim politikası.
- [ ] Reputation geçmiş karşılaştırmasının gerçek sağlayıcı verileri üzerinde doğrulanması; aynı sürümlü başarılı kayıtların risk/confidence deltalarının ürün kabulüyle gözden geçirilmesi.
- [ ] 15 dakikalık assessment lease ve 4 dakikalık heartbeat politikasının gerçek üretim yükünde doğrulanması; gerekirse lease/heartbeat aralıklarının ayarlanması.
- [ ] Gerçek Supabase ve canlı sağlayıcılarla uçtan uca kabul, hata-yük ve performans testleri.
- [ ] Üretim dağıtım yapılandırması, secret yönetimi, log/metric/alert ve yedekleme-retention politikaları.

> CI testlerinin başarılı olması otomatik test paketinin geçtiğini gösterir; gerçek Supabase, harici sağlayıcılar veya üretim dağıtımı üzerinde canlı kabul testi yapıldığı anlamına gelmez.

---

## Güvenlik ve Etik

> **Çok kullanıcılı dağıtım sınırı:** Mevcut API, kullanıcı hesabı/tenant kimliği yerine ortak `API_KEY` ile korunur. Assessment geçmişinde kullanıcı sahipliği veya kullanıcı bazlı satır izolasyonu yoktur; aynı anahtara sahip istemciler aynı ortak geçmişi görebilir. Anahtarı tarayıcı dışındaki güvenilir backend ortamında tutun. Kullanıcı/tenant izolasyonu ve RLS politikaları tamamlanmadan bu kurulumu herkese açık çok kiracılı hizmet olarak sunmayın.

Proje, internet kaynaklarının güvenilirliğini değerlendirmek
ve güvenlik farkındalığını artırmak amacıyla geliştirilmektedir.

- Yalnızca analiz edilmesine izin verilen hedefler kullanılmalıdır.
- API anahtarları kaynak kod içerisinde saklanmamalıdır.
- Hassas bilgiler içeren URL'ler üçüncü taraflarla paylaşılmamalıdır.
- Harici servislerin kullanım koşullarına uyulmalıdır.
- İzinsiz port taraması gerçekleştirilmemelidir.
- CAPTCHA ve erişim korumaları aşılmamalıdır.

---

## Katkıda Bulunma

Geliştirme ortamı, ekip çalışma kuralları ve projeye katkıda
bulunma süreci hakkında ayrıntılı bilgi için
[CONTRIBUTING.md](CONTRIBUTING.md) dosyasını inceleyebilirsiniz.

---

## Infrastructure Analysis API ve Web Arayüzü

Infrastructure modülü, ortak veri standardını koruyan FastAPI ve Supabase katmanıyla birlikte kullanılabilir.

### Backend kurulumu

Komutları depo kökünden çalıştırın:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

`backend/.env` içinde Supabase bağlantısını ve güçlü bir `API_KEY` değerini tanımlayın. `SUPABASE_SERVICE_ROLE_KEY` yalnızca backend ortamında tutulmalıdır.

### Veritabanı

Supabase SQL Editor üzerinden `database/migrations/` altındaki migration dosyalarını numara sırasıyla bir kez uygulayın. Güncel migration zinciri 020 ile biter ve `database/all_migrations.sql` aynı zincirin birleştirilmiş sürümüdür. Mevcut veritabanında 001–019 uygulanmışsa yalnızca 020 migration'ını çalıştırın. Backend sağlık kontrolü `collection_envelopes` tablosunun varlığını da doğrular.

### API'yi çalıştırma

```powershell
uvicorn app.main:app --reload
```

API varsayılan olarak `http://localhost:8000` adresinde çalışır. OpenAPI arayüzü `/docs`, temel sağlık kontrolü `/health`, veritabanı kontrolü ise kimlik doğrulamalı `/health/db` uç noktasındadır. Infrastructure endpoint'leri `X-API-Key` başlığını gerektirir.

### React arayüzü

Yeni bir terminalde:

```powershell
cd frontend
npm install
Copy-Item .env.example .env.local
npm run dev
```

`frontend/.env.local` içindeki `ITI_API_KEY` değerini backend `API_KEY` ile aynı yapın. Bu değer `VITE_` önekiyle tanımlanmaz; Vite geliştirme proxy'si anahtarı tarayıcı paketine koymadan backend isteğine ekler.

### Geliştirici dokümantasyonu

- [Mimari](docs/architecture.md)
- [API uç noktaları](docs/api.md)
- [Veritabanı ve migration'lar](docs/database.md)
- [Kurulum ve doğrulama](docs/setup.md)
- [Analiz kuralları](docs/rules.md)
- [Feature şeması](docs/features.md)
- [Risk ve confidence skorları](docs/scoring.md)
- [Kanıt üretimi](docs/evidence.md)

