# Aşama 0: Kurulum ve Doğrulama (Windows / VS Code)

Amaç: Aşama 1–9 kodunun kendi bilgisayarınızda, gerçek Supabase ve gerçek ağ üzerinde çalıştığını tek komutla doğrulamak.
Script gizli değerleri (URL, anahtar) **yazdırmaz**; çıktısı güvenle paylaşılabilir.

## 1. Backend ortamı
```powershell
cd internet-trust-intelligence\backend
py -m venv .venv
.venv\Scripts\Activate.ps1          # PowerShell izin hatası verirse: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements-dev.txt
copy .env.example .env
```

## 2. Supabase
1. https://supabase.com üzerinde proje oluşturun.
2. **Project Settings → API**: `Project URL` ve `service_role` anahtarını `backend\.env` içindeki `SUPABASE_URL` ve `SUPABASE_SERVICE_ROLE_KEY` alanlarına yazın.
   `service_role` anahtarı gizlidir: Git'e eklemeyin, kimseyle paylaşmayın.
3. **SQL Editor** → `database\all_migrations.sql` dosyasının **tamamını** yapıştırıp çalıştırın (001–012; boş veritabanı için tek adım).
   Daha önce 001–006'yı çalıştırdıysanız yalnızca 007–012 gerekir. Hata alırsanız mesajı paylaşın.
   (Dosyayı yeniden üretmek için: `bash database/build_combined.sh`.)

## 3. Doğrulama
```powershell
python -m scripts.verify_setup
python -m scripts.verify_setup --domain github.com
```
Beklenen: ortam/paket/yapılandırma ✔, tablolar ve kaynak kayıtları ✔, DNS ve Team Cymru ✔, skorlar ve kanıt ✔, pytest ✔.
Seçenekler: `--skip-tests`, `--skip-db`, `--skip-network`.

### Sık karşılaşılan durumlar
| Belirti | Olası neden / çözüm |
|---|---|
| `Team Cymru ASN: 0/N IP` + uyarı | Ağınız DNS TXT sorgularını engelliyor olabilir → `.env`: `DNS_NAMESERVERS=1.1.1.1,8.8.8.8` |
| `Tablolar: eksik` | Migration'lar çalıştırılmadı → `all_migrations.sql` |
| `Migration 007–011 kolonları: eksik` | 001–006 çalıştırıldı ama sonrası değil → 007–012 |
| DNS `nxdomain` / özel IP | Domain yok veya çözümleyici (ISP) filtreliyor → farklı `--domain` ve `DNS_NAMESERVERS` deneyin |
| `pip install` hatası | Python 3.11+ ve internet bağlantısını kontrol edin |

## 4. Gerçek veriyle kayıt
```powershell
python -m scripts.collect_domain github.com --save
python -m scripts.collect_domain github.com --save      # bir süre sonra tekrar: geçmiş karşılaştırması (anomali) çalışır
pytest tests/live -v                                    # gerçek Supabase testi (test verisini siler)
```

## 5. API doğrulaması (Aşama 10)
```powershell
uvicorn app.main:app --port 8000                    # 1. terminal
python -m scripts.api_smoke --domain github.com     # 2. terminal
pytest tests/test_api.py -v
```

## 6. Frontend doğrulaması (Aşama 11)
```powershell
cd frontend
copy .env.example .env          # API_KEY = backend/.env ile aynı
npm install
npm run typecheck
npm test
npm run build
npm run dev                      # backend ayrı terminalde çalışırken: http://localhost:5173
```
Tarayıcıda: alan adı girin → durum "Çalışıyor" → "Tamamlandı"; skorlar, bulgular, kanıtlar ve IP/ASN sekmeleri dolmalı.
