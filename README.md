# Internet_Trust_Intelligence_Platform
Açıklanabilir Güven ve Risk Değerlendirme Platformu

## Ortak veri standardı (schema_version 1.0)

Dört modül de aynı JSON yapısını kullanır; yalnızca `raw_data` içeriği modüle özeldir.

| Alan | Kural |
|---|---|
| `schema_version` | Herkes için `"1.0"` |
| `collection_id` | Her kayıt için benzersiz UUID |
| `assessment_id` | Aynı analizdeki dört modülü ilişkilendirir; ortak backend aşamasında tek merkezden üretilecek |
| `module` | `domain` / `infrastructure` / `behavior` / `reputation` |
| `target` | Analiz edilen URL, domain ya da IP |
| `sources` | Veri toplanan servisler |
| `collected_at` | UTC ISO 8601 (örn. `2026-12-04T09:15:02Z`) |
| `collection_status` | Yalnızca `success`, `partial`, `failed` |
| `raw_data` | Modülün topladığı veri |
| `normalized_data`, `analysis_result` | Bu aşamada `null` |
| `error` | Hata yoksa `null` |

---

## Reputation modülü

Bir hedefin (URL, domain ya da IP) tehdit istihbaratı kaynaklarındaki kaydını toplar.

### Kaynaklar

| Kaynak | Hedef türü | Anahtar | Not |
|---|---|---|---|
| URLhaus | URL, domain, IP | ücretsiz (auth.abuse.ch) | Zararlı yazılım dağıtan URL'ler |
| VirusTotal | URL, domain, IP | ücretsiz | Düşük kota; istekler arasında 15 sn bekleme var. Ticari kullanım yok |
| AlienVault OTX | URL, domain, IP | ücretsiz | Topluluk tehdit raporları (pulse) |
| AbuseIPDB | yalnızca IP | ücretsiz | Kötüye kullanım raporları |
| OpenPhish | URL, domain, IP | gerekmez | Phishing feed'i; 1 saat önbellek |

Anahtarı tanımlı olmayan kaynak atlanır, kayıt `partial` olur ve `error` alanında belirtilir.

### raw_data yapısı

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

- `indicators`: Sorgulanan her kaynak için bir kayıt.
  - `verdict`: `malicious` | `suspicious` | `harmless` | `unknown`. `unknown`, kaynakta kayıt yok demektir; bu, hedefin temiz olduğu anlamına gelmez.
  - `reference`: Kaynaktaki rapor sayfasının linki.
- `blacklist_matches`: Hedefin geçtiği kara listeler (`urlhaus`, `openphish`, `abuseipdb`, `spamhaus_dbl` ...).
- `phishing_indicators`: Hedefle ilişkili phishing URL'leri ya da raporları.
- `malware_indicators`: Hedefle ilişkili zararlı URL'ler ya da zararlı yazılım aileleri.

### Kurulum

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate            # Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env            # Mac/Linux: cp .env.example .env  → anahtarları doldurun
```

### Kullanım (`backend/` klasöründen)

```bash
python -m modules.reputation example.com
python -m modules.reputation example.com 8.8.8.8 https://site.com/login
python -m modules.reputation --file hedefler.txt            # her satırda bir hedef
python -m modules.reputation example.com --only openphish,urlhaus
```

Her hedef için `backend/data/reputation/<collection_id>.json` oluşur.
`assessment_id` verilmezse her hedef için yerel bir UUID üretilir; ortak backend
aşamasında `--assessment-id <UUID>` ile dışarıdan verilecek.

Güvenlik: `localhost`, özel/rezerve IP'ler (10.x, 192.168.x, 127.x, 169.254.x ...) ve
`.local` gibi iç ağ adları analiz edilmez; kayıt `failed` olarak döner.

### Testler (proje kökünden)

```bash
pytest tests/
```

Testler gerçek API'ye gitmez; sahte yanıtlarla çalışır.

### Ekipte karar verilmesi gerekenler

Standart gereği yeni alan eklemedim. Şunlar analiz aşamasında işe yarayabilir, ekipçe konuşalım:

1. `indicators` içine kaynağın ham sayısal değeri (VirusTotal'da kaç motorun zararlı dediği, AbuseIPDB güven skoru 0–100). Şu an yalnızca `verdict` olarak özetleniyor.
2. `indicators` içine `first_seen` / `last_seen` tarihleri (zaman sönümlü skor için).
3. `error` alanının tipi: şu an metin (`"virustotal: HTTP 429; otx: ..."`). Kaynak bazlı nesne (`{"virustotal": "HTTP 429"}`) daha kolay işlenebilir.
