# Behavior risk kaydı

## Kurulum sırası

1. Ortamda ortak tabloları, özellikle evidence_sources tablosunu ve gerekli yetkileri doğrulayın.
2. [013](../database/migrations/013_behavior_results.sql) Behavior tablosunu, indeksleri,
   RLS korumasını ve http_observation kaynağını oluşturur.
3. [014](../database/migrations/014_behavior_risk_fields.sql) sadece public.behavior_results
   tablosunu genişletir. Kolonlar nullable ve varsayılan değersiz olmalıdır.
   Tablo yoksa veya mevcut tipler uyumsuzsa işlem hata verir.
4. PostgREST şema önbelleğinde üç alanın görünürlüğünü doğruladıktan sonra yeni
   yazıcıyı devreye alın. Yalnızca 013 olan ortamda okuma desteklenir. Yeni alanları
   kabul etmeyen bir sunucuda kayıt başarısız olur, analiz sonucu yine döner.

Bu geliştirmede SQL çalıştırılmadı. Kullanıcının kontrol ettiği ortamda iki nesne için
NULL dönmesi diğer ortamların durumunu veya bütün migration geçmişini açıklamaz.

## Saklanan değerler

| Durum | risk_score SMALLINT | risk_contributions JSONB | score_model_version TEXT |
| --- | --- | --- | --- |
| Eski kayıt | NULL | NULL | NULL |
| Kısmi, başarısız veya ölçülemeyen | NULL | {} | 1.0 |
| Ölçüldü ve katkı yok | 0 | {} | 1.0 |
| HTML yanıtında yalnızca CSP eksik | 5 | {"CSP_MISSING":5} | 1.0 |

Ortak ölçek 0–100 tam sayıdır. Sürüm 1.0 en fazla 65 üretir. HTTPS düşüşü 50,
aksi halde son HTTP bağlantısı 40, HTTPS üzerinde etkin olmayan HSTS 10 ve
HTML için eksik CSP 5 puandır. Hesapta yeniden ölçekleme yapılmaz.
100 ölçek sınırıdır. 1.0 katkılarıyla açıklanamadığından bu sürümde 100 puanlı
bir kayıt doğrulamadan geçmez.

## Yazma ve geri okuma

Analiz servisi sürümü ve katkıları hesaplama anında yanıta ekler. build_behavior_record
bu değerleri mevcut hedef, kimlik, gözlem ve bulgu özetiyle birlikte aktarır.
BehaviorResultRecord yalnızca kayıtlı bulgulara ve HTML bilgisine uyan katkıları kabul eder.
Serbest anahtarlar, iç içe JSON, boolean ve kesirli puanlar kabul edilmez. Ham başlık,
yol, sorgu parametreleri, başlık metni ve hata ayrıntıları kalıcı kayda alınmaz.

Veritabanı kısıtı izinli katkıları, toplama durumunu, toplamı ve sürüm biçimini denetler.
Bulgu eşleşmesi uygulamada doğrulanır. Üç alanın birlikte eksik olduğu 013 yanıtları
ve birlikte NULL olduğu eski satırlar okunabilir. Eksik projeksiyonun diğer biçimleri
reddedilir. Eski kayıtlar güncel ağırlıklarla doldurulmaz. Sürümlü kayıtlar okunurken
saklanan puan döner. Sürüme ait hesap yalnızca tutarlılık denetiminde kullanılır.

collection_id üzerinden UUIDv5 analiz kimliği korunur. 23505 sonrasında repository
üç alan dahil tüm kayıt içeriğini karşılaştırır. Aynı satırın tekrarı başarılıdır.
Eski satırla puanlı tekrar veya başka geçerli bir içerik çakışır. Bozuk satır
doğrulama hatası verir. Hiçbirinde mevcut sonuç güncellenmez. assessment_id değişmez.

## Sonraki sürüm ve doğrulama

Yeni ağırlıklar için yeni sürüm, ayrı doğrulayıcı ve uyumlu veritabanı kısıtı gerekir.
1.0 fonksiyonunu ve geçmişte kullanılan kural kodlarını koruyun. rules_version,
schema_version ve score_model_version bağımsızdır. Ortak orchestrator eklenmedi.

İzole PostgreSQL ortamında uygulama onayı alındığında boş tablo, eski satırlar,
tekrar çalıştırma, uyumsuz tip, aynı isimli farklı kısıt, RLS, JSONB dönüşümleri ve
eşzamanlı eklemeler ayrıca sınanmalıdır. 014 aynı isimli doğrulanmış CHECK varsa
yeniden eklemez. Elle oluşturulmuş aynı isimli kısıtların tanımını geçişten önce kontrol edin.
