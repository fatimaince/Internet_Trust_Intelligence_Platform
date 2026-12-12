# Internet Trust Intelligence – Infrastructure Analysis

Domain'e ait IP/ASN altyapı verilerini toplayıp, açıklanabilir kurallarla analiz eden, Risk Score ve Confidence Score'u ayrı üreten modül.

Stack: FastAPI · Supabase (PostgreSQL) · React + TypeScript · Pytest.

Kurulum: `docs/setup.md` · Mimari: `docs/architecture.md` · API: `docs/api.md`

**Durum:** Aşama 1–5 yazıldı (iskelet, veritabanı, IP/ASN veri toplama, veri temizleme, feature engineering). Gerçek Supabase ve gerçek ağ doğrulaması kullanıcı tarafında bekleniyor. Veri toplama, analiz, skor, API ve frontend sonraki aşamalardır.

Veritabanı şeması: `docs/database.md`
Veri kaynakları ve kullanım koşulları: `docs/data-sources.md`
Temizleme kuralları: `docs/cleaning.md`
Feature şeması: `docs/features.md`
