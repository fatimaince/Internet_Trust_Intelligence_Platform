# Ekip Çalışma Rehberi

Dört kişi aynı repoda çalışıyoruz. Birbirimizin kodunu bozmamak ve modülleri
sonradan sorunsuz birleştirebilmek için bu kurallara uyalım.

## 1. İlk kurulum (bir kez)

```powershell
git clone https://github.com/fatimaince/Internet_Trust_Intelligence_Platform.git
cd Internet_Trust_Intelligence_Platform\backend
python -m venv .venv
.venv\Scripts\activate                 # Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env                 # Mac/Linux: cp .env.example .env
cd ..
pytest tests                           # hepsi geçmeli
```

PowerShell `running scripts is disabled` hatası verirse bir kez şunu çalıştırın:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

## 2. Her çalışmaya başlarken

`main` korumalıdır: doğrudan `main`'e push yapılamaz. Her iş ayrı bir branch'te yapılır.

```powershell
git checkout main
git pull                               # en güncel main'i al
git checkout -b domain/rdap-collector  # yeni branch: <modül>/<kısa-açıklama>
```

Branch adı örnekleri: `domain/dns-sorgusu`, `infrastructure/ripestat`,
`behavior/redirect-zinciri`, `reputation/virustotal-skor`, `common/trust-engine`.

## 3. Kod yazarken

**Klasörler**

| Ne? | Nereye? |
|---|---|
| Modülünüzün kodu | `backend/modules/<modül>/` (`domain`, `infrastructure`, `behavior`, `reputation`) |
| Ortak kod (JSON standardı, ileride Trust Engine vb.) | `backend/common/` |
| Testler | `tests/test_<modül>_*.py` |
| Toplanan veriler | `backend/data/<modül>/` (GitHub'a yüklenmez) |

**Ortak JSON standardı**: Kendi modülünüze kopyalamayın, `backend/common/envelope.py`
dosyasından import edin:

```python
from common.envelope import CollectionEnvelope, empty_raw_data, new_uuid, save_record

raw = empty_raw_data("domain")          # ekibin domain şablonu, boş hâli
raw["dns"]["A"] = [...]                 # gerçek veriyle doldurun

record = CollectionEnvelope(
    assessment_id=assessment_id,
    module="domain",
    target="example.com",
    sources=["rdap", "dns"],
    collection_status="success",        # success | partial | failed
    raw_data=raw,
).model_dump()

save_record(record)                     # doğrular ve data/domain/<collection_id>.json olarak yazar
```

Standartta olmayan bir alan eklenirse `CollectionEnvelope` hata verir. Yeni alan
gerekiyorsa önce ekipçe karar verin, sonra `backend/common/envelope.py` dosyasını
güncelleyen ayrı bir PR açın.

**Bağımlılıklar**: Yeni bir kütüphane kullanıyorsanız `backend/requirements.txt`
dosyasına ekleyin (örn. `dnspython>=2.6`). Başkalarının eklediği satırları silmeyin.

**API anahtarları**: Yalnızca `backend/.env` dosyasında. Yeni bir anahtar
gerekiyorsa adını (değerini değil) `backend/.env.example` dosyasına ekleyin.
Repo public: `.env` dosyası ya da gerçek anahtar **asla** commit edilmez. Yanlışlıkla
yüklenirse dosyayı silmek yetmez, anahtarı hemen iptal edip yenisini alın.

**Testler**: Testler gerçek API'ye gitmemeli; sahte yanıt kullanın
(örnekler: `tests/test_reputation_providers.py`, yardımcılar: `tests/conftest.py`).

## 4. İş bitince

```powershell
cd ..                                  # proje kökü
pytest tests                           # hepsi geçmeli
git status                             # .env listede OLMAMALI
git add .
git commit -m "Domain: RDAP ile kayıt bilgileri toplanıyor"
git push -u origin domain/rdap-collector
```

Ardından GitHub'da **Compare & pull request** butonuna basıp PR açın.
PR açıklamasına ne yaptığınızı ve nasıl denendiğini yazın.

## 5. Pull request

- PR açılınca **testler otomatik çalışır** (Python 3.11 ve 3.12). Sonuç PR sayfasında
  ✓ ya da ✗ olarak görünür. ✗ varsa **Details** linkinden hatayı görün ve düzeltin.
- Testler geçmeden birleştirmeyin.
- Başka birinin modülündeki dosyayı değiştirmeniz gerekiyorsa PR'da o kişiyi
  etiketleyin.
- Birleştirdikten sonra GitHub'ın önerdiği **Delete branch** butonuyla branch'i silin.

## 6. Sık sorunlar

| Sorun | Çözüm |
|---|---|
| `git push` reddedildi (`protected branch`) | `main`'e doğrudan push yapılamaz. Branch açıp PR gönderin. |
| `ModuleNotFoundError: No module named 'common'` ya da `'modules'` | Komutu `backend/` klasöründen çalıştırın; testleri proje kökünden (`pytest tests`). |
| PR'da "This branch has conflicts" | `git checkout main && git pull && git checkout <branch> && git merge main`, çakışan dosyaları düzeltin, commit + push. |
| `python-dotenv could not parse statement` | `.env` satırı `ISIM=deger` biçiminde değil (boşluk, tırnak ya da kırılmış satır). |
