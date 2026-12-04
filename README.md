# Internet Trust Intelligence Platform

[![Testler](https://github.com/fatimaince/Internet_Trust_Intelligence_Platform/actions/workflows/tests.yml/badge.svg)](https://github.com/fatimaince/Internet_Trust_Intelligence_Platform/actions/workflows/tests.yml)

Açıklanabilir Güven ve Risk Değerlendirme Platformu

Bir domain, IP adresi ya da URL'nin güvenilirliğini; domain kayıtları, sunucu
altyapısı, web davranışı ve tehdit istihbaratı verilerinden yararlanarak
değerlendiren, sonucunu kanıtlarıyla birlikte sunan bir platform.

---

## İçindekiler

1. [Genel bakış](#genel-bakış)
2. [Modüller ve sorumlular](#modüller-ve-sorumlular)
3. [Teknolojiler](#teknolojiler)
4. [Proje yapısı](#proje-yapısı)
5. [Ortak veri standardı (v1.0)](#ortak-veri-standardı-v10)
6. [Reputation modülü](#reputation-modülü)
7. [Kurulum](#kurulum)
8. [Kullanım](#kullanım)
9. [Testler](#testler)
10. [Sık karşılaşılan sorunlar](#sık-karşılaşılan-sorunlar)
11. [Çalışma kuralları](#çalışma-kuralları)
12. [Ekipte karar verilmesi gerekenler](#ekipte-karar-verilmesi-gerekenler)
13. [Durum](#durum)

> Ekip olarak nasıl çalışacağımız (branch, PR, ortak kod) için: **[CONTRIBUTING.md](CONTRIBUTING.md)**

---

## Genel bakış

```
Kullanıcı bir hedef girer (domain / IP / URL)
                 │
   ┌─────────────┼─────────────┬─────────────┐
   ▼             ▼             ▼             ▼
 Domain    Infrastructure   Behavior    Reputation      ← her modül kendi verisini toplar
   └─────────────┴──────┬──────┴─────────────┘
                        ▼
          Ortak JSON (schema_version 1.0)               ← aynı assessment_id ile ilişkilendirilir
                        ▼
                 Supabase / PostgreSQL
                        ▼
     Normalizasyon → Feature engineering → Analiz
                        ▼
              Trust Engine → Risk skoru
                        ▼
              Kanıt destekli sonuç (API + arayüz)
```

Veri toplama **pasif** yapılır: herkese açık API'ler, DNS/RDAP sorguları ve
tehdit istihbaratı kaynakları kullanılır. İzinsiz port taraması yapılmaz,
CAPTCHA ya da bot korumaları aşılmaya çalışılmaz.

## Modüller ve sorumlular

| Modül | Sorumlu | Ne toplar? | Kaynaklar |
|---|---|---|---|
| Domain | Aynur | Kayıt bilgileri, domain yaşı, DNS kayıtları, TLS sertifikası | RDAP, DNS, Certificate Transparency |
| Infrastructure | Sümeyye | IP, ASN, kuruluş, ülke, ağ, hosting sağlayıcısı | RIPEstat, BGPView, IPinfo |
| Behavior | Delal | HTTP durum kodu, yanıt süresi, yönlendirmeler, güvenlik başlıkları | HTTPX / Requests, BeautifulSoup |
| Reputation | Fatma | Kara liste, phishing ve zararlı yazılım kayıtları | URLhaus, VirusTotal, AlienVault OTX, AbuseIPDB, OpenPhish |

Ortak işler (Trust Engine, evidence sistemi, ortak API, ortak arayüz, entegrasyon
ve performans testleri) iş yükü dağılımına göre paylaştırılmıştır.

## Teknolojiler

| Alan | Teknoloji |
|---|---|
| Dil | Python 3.11+ |
| Backend / API | FastAPI *(planlanan)* |
| Veri doğrulama | Pydantic |
| Veritabanı | Supabase (PostgreSQL) *(entegrasyon aşamasında)* |
| Analiz | Pandas, NumPy, scikit-learn *(planlanan)* |
| Test | Pytest |
| Frontend | HTML, CSS, JavaScript *(planlanan)* |
| Sürüm kontrolü | Git, GitHub |

## Proje yapısı

```
Internet_Trust_Intelligence_Platform/
├── README.md
├── CONTRIBUTING.md                # Ekip çalışma rehberi
├── .gitignore
├── .github/workflows/tests.yml    # Her PR'da testleri otomatik çalıştırır
├── backend/
│   ├── .env.example               # API anahtarı şablonu (.env olarak kopyalanır)
│   ├── requirements.txt
│   ├── common/                    # Dört modülün ORTAK kodu
│   │   └── envelope.py            # Ortak JSON standardı + 4 modülün raw_data şablonları
│   └── modules/
│       └── reputation/            # Reputation modülü
│           ├── __main__.py        # Komut satırı: python -m modules.reputation
│           ├── collector.py       # Kaynakları sorgular, ortak JSON'u üretir
│           ├── raw_data.py        # Reputation raw_data modeli
│           ├── targets.py         # Hedef ayrıştırma + güvenlik kontrolü
│           └── providers/         # Her tehdit istihbaratı kaynağı ayrı dosyada
│               ├── base.py        # Ortak HTTP altyapısı (tekrar deneme, kota)
│               ├── urlhaus.py
│               ├── virustotal.py
│               ├── otx.py
│               ├── abuseipdb.py
│               └── openphish.py
└── tests/                         # Pytest testleri (gerçek API'ye gitmez)
```

Diğer modüller kendi klasörlerini aynı düzende `backend/modules/<modül_adı>/`
altına ekler ve ortak JSON standardını `backend/common/envelope.py` dosyasından
import eder (kopyalamaz). Ayrıntılar: [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Ortak veri standardı (v1.0)

Dört modül de **aynı JSON yapısını** kullanır. Modüller arasında yalnızca
`raw_data` alanının içeriği farklıdır. Bu yapı Supabase/PostgreSQL
entegrasyonunda da esas alınacaktır.

Standart kod olarak **`backend/common/envelope.py`** dosyasında tanımlıdır.
Kurallara uymayan bir kayıt (eksik ya da fazla alan, yanlış durum değeri, UTC
olmayan zaman ...) kaydedilmeden önce reddedilir:

```python
from common.envelope import CollectionEnvelope, empty_raw_data, save_record

record = CollectionEnvelope(
    assessment_id=assessment_id, module="domain", target="example.com",
    sources=["rdap"], collection_status="success", raw_data=empty_raw_data("domain"),
).model_dump()
save_record(record)      # -> data/domain/<collection_id>.json
```

```json
{
  "schema_version": "1.0",
  "collection_id": null,
  "assessment_id": null,
  "module": null,
  "target": null,
  "sources": [],
  "collected_at": null,
  "collection_status": null,
  "raw_data": {},
  "normalized_data": null,
  "analysis_result": null,
  "error": null
}
```

### Kurallar

| # | Alan | Kural |
|---|---|---|
| 1 | `schema_version` | Herkes için `"1.0"` |
| 2 | `collection_id` | Her kayıt için benzersiz UUID |
| 3 | `module` | `domain`, `infrastructure`, `behavior` ya da `reputation` |
| 4 | `target` | Analiz edilen URL, domain ya da IP |
| 5 | `sources` | Veri toplanan servisler ve araçlar |
| 6 | `collected_at` | UTC, ISO 8601 (`YYYY-MM-DDTHH:MM:SSZ`) |
| 7 | `collection_status` | Yalnızca `success`, `partial` ya da `failed` |
| 8 | `raw_data` | Modülün topladığı veri (şablonlar aşağıda) |
| 9 | `normalized_data`, `analysis_result` | Veri toplama aşamasında `null` |
| 10 | `error` | Hata yoksa `null` |

**`assessment_id`**: Aynı analizdeki dört modülün sonuçlarını ilişkilendirir.
Ortak backend aşamasında **tek merkezden** üretilecektir. O aşamaya kadar her
modül kendi denemelerinde yerel bir UUID kullanabilir.

### Modüllere göre `raw_data` şablonları

- Kaynaktan alınamayan bilgi için `null` ya da boş liste kullanılır.
- Gerçek veri toplanmadan örnek değer yazılmaz.
- Ortak alanlar hiçbir modülde değiştirilmez; yeni alan eklemeden önce ekipçe karar verilir.

<details>
<summary><b>Domain</b> (Aynur)</summary>

```json
{
  "rdap": { "registration_date": null, "expiration_date": null, "registrar": null, "domain_age_days": null },
  "dns": { "A": [], "AAAA": [], "NS": [], "MX": [], "TXT": [] },
  "tls": { "issuer": null, "valid_from": null, "valid_to": null }
}
```
</details>

<details>
<summary><b>Infrastructure</b> (Sümeyye)</summary>

```json
{
  "ip_address": null,
  "asn": null,
  "organization": null,
  "country": null,
  "network": null,
  "hosting_provider": null
}
```
</details>

<details>
<summary><b>Behavior</b> (Delal)</summary>

```json
{
  "status_code": null,
  "response_time_seconds": null,
  "https_enabled": null,
  "redirect_count": 0,
  "redirect_chain": [],
  "content_type": null,
  "page_title": null,
  "security_headers": { "hsts": null, "csp": null }
}
```
</details>

<details open>
<summary><b>Reputation</b> (Fatma)</summary>

```json
{
  "indicators": [
    { "provider": null, "verdict": null, "threat_type": null, "reference": null }
  ],
  "blacklist_matches": [],
  "phishing_indicators": [],
  "malware_indicators": []
}
```
</details>

---

## Reputation modülü

Bir hedefin tehdit istihbaratı kaynaklarında **kötü olarak kaydı olup
olmadığını** toplar. Her kaynak hedefi ayrı ayrı sorgular; sonuçlar ortak
JSON'un `raw_data` alanında birleştirilir.

### Kaynaklar

| Kaynak | Desteklenen hedef | API anahtarı | Ne söyler? |
|---|---|---|---|
| [URLhaus](https://urlhaus.abuse.ch/) | URL, domain, IP | Ücretsiz ([auth.abuse.ch](https://auth.abuse.ch/)) | Zararlı yazılım dağıtan URL'ler |
| [VirusTotal](https://www.virustotal.com/) | URL, domain, IP | Ücretsiz | 70+ güvenlik motorunun değerlendirmesi |
| [AlienVault OTX](https://otx.alienvault.com/) | URL, domain, IP | Ücretsiz | Topluluk tehdit raporları (pulse) |
| [AbuseIPDB](https://www.abuseipdb.com/) | Yalnızca IP | Ücretsiz | Kötüye kullanım raporları |
| [OpenPhish](https://openphish.com/) | URL, domain, IP | Gerekmez | Güncel phishing URL listesi |

- **VirusTotal** ücretsiz API'sinin kotası düşüktür ve ticari kullanıma izin
  vermez. Kod, istekler arasında 15 saniye bekler; çok sayıda hedef sorgulamak
  zaman alır.
- **OpenPhish** listesi bir kez indirilir ve 1 saat önbellekte tutulur.
- **AbuseIPDB** domain ya da URL hedeflerde atlanır (hata sayılmaz).
- API anahtarı tanımlı olmayan kaynak atlanır ve `error` alanında belirtilir.

### `raw_data` alanlarının anlamı

| Alan | Açıklama |
|---|---|
| `indicators` | Sorgulanan her kaynak için bir kayıt |
| `indicators[].provider` | Kaynağın adı (`urlhaus`, `virustotal`, `alienvault_otx`, `abuseipdb`, `openphish`) |
| `indicators[].verdict` | Kaynağın hükmü (aşağıdaki tablo) |
| `indicators[].threat_type` | Tehdit türü (`phishing`, `malware`, `malware_download`, `abuse`) ya da `null` |
| `indicators[].reference` | Kaynaktaki rapor sayfasının linki (kanıt için) |
| `blacklist_matches` | Hedefin geçtiği kara listeler (`urlhaus`, `openphish`, `abuseipdb`, `spamhaus_dbl` ...) |
| `phishing_indicators` | Hedefle ilişkili phishing URL'leri ya da raporları |
| `malware_indicators` | Hedefle ilişkili zararlı URL'ler ya da zararlı yazılım aileleri |

### `verdict` değerleri

| Değer | Anlamı |
|---|---|
| `malicious` | Kaynak hedefi zararlı olarak işaretlemiş |
| `suspicious` | Kaynakta şüpheli kayıt var, ama kesin değil |
| `harmless` | Kaynak hedefi açıkça zararsız olarak değerlendirmiş |
| `unknown` | Kaynakta kayıt yok. **Bu, hedefin temiz olduğu anlamına gelmez.** |

Kaynak bazında nasıl belirlendiği:

| Kaynak | `malicious` | `suspicious` | `harmless` |
|---|---|---|---|
| URLhaus | Aktif (online) zararlı URL var ya da URL listede | Yalnızca pasif (offline) kayıt var | — |
| VirusTotal | En az **3** motor "malicious" demiş | 1–2 motor "malicious" ya da en az 1 motor "suspicious" demiş | Motorlar "harmless" demiş |
| OTX | — | Hedef en az bir pulse'ta geçiyor | Beyaz listede **ve** liste hedefin kendisini kapsıyor (IP, ya da birebir aynı domain). URL'ler ve beyaz listedeki bir platformun alt alan adları hiçbir zaman `harmless` olmaz |
| AbuseIPDB | Güven skoru ≥ 50 | Güven skoru 1–49 | Beyaz listede |
| OpenPhish | Hedef listede | — | — |

### `collection_status` nasıl belirlenir?

| Durum | Ne zaman? |
|---|---|
| `success` | Uygulanabilir tüm kaynaklar sorunsuz yanıt verdi |
| `partial` | En az bir kaynak yanıt verdi, en az biri hata verdi ya da anahtarı yok |
| `failed` | Hiçbir kaynaktan veri alınamadı ya da hedef geçersiz |

### Güvenlik

Backend'in iç ağdaki sistemlere istek atmak için kötüye kullanılmasını (SSRF)
önlemek amacıyla şu hedefler **analiz edilmez** ve kayıt `failed` döner:

- `localhost` ve `.local`, `.internal`, `.lan` gibi iç ağ adları
- Özel ve rezerve IP'ler: `10.x`, `172.16–31.x`, `192.168.x`, `127.x`, `169.254.x` ...
- `http` ve `https` dışındaki şemalar (`ftp://`, `file://` ...)

API anahtarları yalnızca `backend/.env` dosyasında tutulur ve bu dosya
`.gitignore` sayesinde GitHub'a yüklenmez.

---

## Kurulum

Gereksinimler: **Python 3.11+** ve **Git**.

```powershell
git clone https://github.com/fatimaince/Internet_Trust_Intelligence_Platform.git
cd Internet_Trust_Intelligence_Platform\backend

python -m venv .venv
.venv\Scripts\activate                 # Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt

copy .env.example .env                 # Mac/Linux: cp .env.example .env
notepad .env                           # anahtarları doldurun
```

`.env` dosyasında her satır `ISIM=deger` biçiminde olmalıdır: `=` etrafında
boşluk, tırnak ve satır kırılması olmamalıdır.

```
URLHAUS_AUTH_KEY=...
VIRUSTOTAL_API_KEY=...
OTX_API_KEY=...
ABUSEIPDB_API_KEY=...
```

| Anahtar | Nereden alınır? |
|---|---|
| `URLHAUS_AUTH_KEY` | [auth.abuse.ch](https://auth.abuse.ch/) → giriş yap → Auth-Key oluştur |
| `VIRUSTOTAL_API_KEY` | [virustotal.com](https://www.virustotal.com/) → kayıt ol → profil → API Key |
| `OTX_API_KEY` | [otx.alienvault.com](https://otx.alienvault.com/) → kayıt ol → Settings → OTX Key |
| `ABUSEIPDB_API_KEY` | [abuseipdb.com](https://www.abuseipdb.com/) → kayıt ol → Account → API → Create Key |

## Kullanım

Komutlar `backend/` klasöründen, sanal ortam açıkken (`(.venv)`) çalıştırılır.

```powershell
# Tek hedef
python -m modules.reputation example.com

# Birden fazla hedef (domain, IP, URL karışık olabilir)
python -m modules.reputation example.com 8.8.8.8 https://site.com/login

# Dosyadan hedef okuma (her satırda bir hedef, # ile başlayan satırlar yorum)
python -m modules.reputation --file hedefler.txt

# Yalnızca belirli kaynaklar
python -m modules.reputation example.com --only openphish,urlhaus

# Ortak backend'in verdiği assessment_id ile (tek hedef)
python -m modules.reputation example.com --assessment-id 3f6c1c2e-...

# Yardım
python -m modules.reputation --help
```

### Çıktı

Her hedef için `backend/data/reputation/<collection_id>.json` dosyası oluşur.
Ekranda her hedef için durum, kaynakların hükümleri, varsa hatalar ve dosya
yolu gösterilir.

Toplanan veriler (`backend/data/`) GitHub'a yüklenmez.

---

## Testler

Proje kök klasöründen:

```powershell
pytest tests/
```

Testler gerçek API'lere bağlanmaz; sahte yanıtlar kullanır. Bu yüzden internet
ya da API anahtarı olmadan, saniyeler içinde çalışır. Her pull request'te GitHub
Actions testleri Python 3.11 ve 3.12'de otomatik çalıştırır.

| Dosya | Neyi test eder? |
|---|---|
| `test_common_envelope.py` | Ortak JSON standardının 10 kuralı, 4 modülün raw_data şablonları, fazladan alan eklenememesi |
| `test_reputation_raw_data.py` | Reputation raw_data modelinin ortak şablonla uyumu |
| `test_reputation_targets.py` | Hedef türü tespiti, localhost/özel IP engelleme |
| `test_reputation_providers.py` | Her kaynağın yanıtının doğru yorumlanması, tekrar deneme, kota beklemesi |
| `test_reputation_collector.py` | `success` / `partial` / `failed` durumları, JSON dosyası, komut satırı |

## Sık karşılaşılan sorunlar

| Hata | Çözüm |
|---|---|
| `running scripts is disabled on this system` (activate sırasında) | PowerShell'de bir kez: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `python-dotenv could not parse statement starting at line N` | `.env` dosyasının N. satırı `ISIM=deger` biçiminde değil: boşluk, tırnak ya da kırılmış satır var |
| `<kaynak>: API anahtarı tanımlı değil` | İlgili anahtar `.env` dosyasında yok ya da boş |
| `yetkisiz (HTTP 401)` / `(HTTP 403)` | Anahtar yanlış kopyalanmış ya da iptal edilmiş |
| `3 denemede başarısız (HTTP 429)` | Kaynağın kotası doldu; bir süre sonra tekrar deneyin |
| `ModuleNotFoundError: No module named 'modules'` ya da `'common'` | Komutu `backend/` klasöründen çalıştırın |
| `ModuleNotFoundError: No module named 'pydantic'` | `pip install -r requirements.txt` |

## Çalışma kuralları

Ayrıntılı rehber: **[CONTRIBUTING.md](CONTRIBUTING.md)**

- `main` korumalıdır; doğrudan push yapılamaz. Herkes kendi branch'inde çalışır
  (örn. `domain/rdap-collector`) ve pull request ile birleştirir.
- Pull request'te testler otomatik çalışır; testler geçmeden birleştirilmez.
- API anahtarları ve `.env` dosyası **asla** GitHub'a yüklenmez (repo public).
  Bir anahtar yanlışlıkla yüklenirse dosyayı silmek yetmez: anahtar hemen
  iptal edilip yenisi alınmalıdır.
- Ortak JSON standardındaki alanlar değiştirilmez. Yeni alan gerekiyorsa önce
  ekipçe karar verilir.
- Her modül kendi testlerini `tests/test_<modül>_*.py` olarak yazar.

## Ekipte karar verilmesi gerekenler

Standart gereği yeni alan eklenmedi. Analiz aşamasında işe yarayabilecek,
konuşulması gereken konular:

1. **Kaynakların sayısal değerleri**: VirusTotal'da kaç motorun "zararlı"
   dediği, AbuseIPDB'nin 0–100 güven skoru. Şu an yalnızca `verdict` olarak
   özetleniyor; risk skoru için ham sayılar daha değerli olabilir.
2. **Zaman bilgisi**: `indicators` içinde `first_seen` / `last_seen`. Eski bir
   kayıt ile dünkü kaydın aynı ağırlıkta sayılmaması için.
3. **`error` alanının tipi**: Şu an metin (`"virustotal: HTTP 429; otx: ..."`).
   Kaynak bazlı bir nesne (`{"virustotal": "HTTP 429"}`) daha kolay işlenebilir.
4. **`verdict` eşikleri**: VirusTotal için gerçek veri testine göre 3 motor eşiği
   seçildi (temiz `8.8.8.8`'i 92 motordan 1'i, %100 zararlı bir IP'yi 10'u işaretledi).
   Diğer kaynakların eşikleri de gerekirse gözden geçirilebilir.

## Durum

**Reputation modülü**

- [x] Ortak JSON standardına uygun veri toplama
- [x] URLhaus, VirusTotal, AlienVault OTX, AbuseIPDB, OpenPhish kaynakları
- [x] Hedef güvenlik kontrolü (SSRF önlemi)
- [x] Unit testler + GitHub Actions ile otomatik test
- [x] Gerçek veri testi: OpenPhish, AbuseIPDB, URLhaus, VirusTotal (temiz ve bilinen zararlı hedeflerle)
- [x] Gerçek veri testi: OTX (temiz ve bilinen zararlı hedeflerle)
- [ ] Supabase entegrasyonu (ortak şema belirlendikten sonra)
- [ ] Feature engineering, analiz algoritması, anomali tespiti, risk skoru
- [ ] Evidence üretimi, API, arayüz
- [ ] Teknik dokümantasyon
