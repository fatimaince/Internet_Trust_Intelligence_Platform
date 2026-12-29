# Internet Trust Intelligence – Infrastructure Analysis

Domain'e ait IP/ASN altyapı verilerini toplayıp, açıklanabilir kurallarla analiz eden, Risk Score ve Confidence Score'u ayrı üreten modül.

Stack: FastAPI · Supabase (PostgreSQL) · React + TypeScript · Pytest.

Kurulum: `docs/setup.md` · Mimari: `docs/architecture.md` · API: `docs/api.md`

**Durum:** Aşama 1–11 yazıldı (iskelet, veritabanı, veri toplama, temizleme, feature engineering, analiz kuralları, anomali tespiti, skorlama, evidence, API, frontend). Gerçek Supabase ve gerçek ağ doğrulaması kullanıcı tarafında bekleniyor. Veri toplama, analiz, skor, API ve frontend sonraki aşamalardır.

Veritabanı şeması: `docs/database.md`
Veri kaynakları ve kullanım koşulları: `docs/data-sources.md`
Temizleme kuralları: `docs/cleaning.md`
Feature şeması: `docs/features.md`
Analiz kuralları ve severity felsefesi: `docs/rules.md`
Skor modeli (Risk ve Confidence): `docs/scoring.md`
Evidence ve kaynak yönetimi: `docs/evidence.md`
Kurulum ve doğrulama (Aşama 0): `docs/verification.md` — `python -m scripts.verify_setup`
API: `docs/api.md`
Frontend: `docs/frontend.md`
