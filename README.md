# Internet_Trust_Intelligence_Platform
Açıklanabilir Güven ve Risk Değerlendirme Platformu

## Reputation modülü (veri toplama)

### Kurulum
```bash
cd backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env    # anahtarları doldurun
```

### 1. Supabase şeması
Supabase panelinde **SQL Editor** → `supabase/migrations/001_reputation_schema.sql` içeriğini yapıştırıp çalıştırın.

### 2. Önce yerelde deneyin (Supabase gerekmez)
```bash
cd backend
python -m modules.reputation.run_collectors openphish --dry-run
```
Kayıtlar `backend/data/openphish.jsonl` dosyasına yazılır.

### 3. Supabase'e yazma
`.env` dosyasını doldurduktan sonra:
```bash
python -m modules.reputation.run_collectors              # tüm kaynaklar
python -m modules.reputation.run_collectors urlhaus      # tek kaynak
```
Her çalışma `reputation_collector_runs` tablosuna kaydedilir. Aynı kayıt
tekrar gelirse `payload_hash` sayesinde ikinci kez yazılmaz.

### Testler
```bash
pytest tests/
```

### Kaynaklar
| Kaynak | Tür | Anahtar | Önerilen sıklık |
|---|---|---|---|
| OpenPhish | phishing URL | gerekmez | 6 saatte bir |
| URLhaus | malware URL | ücretsiz (auth.abuse.ch) | saatte bir |
| AbuseIPDB | kötü IP | ücretsiz (abuseipdb.com) | günde bir (limit düşük) |
