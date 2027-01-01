# Behavior API and shared dashboard integration

## Endpoint

`POST /api/behavior/analyze`

The endpoint is registered in the existing FastAPI application and uses the same `require_api_key` dependency as Infrastructure. The existing Vite `/api` proxy adds `X-API-Key` from `frontend/.env.local` (`ITI_API_KEY`); the browser does not receive the secret.

Example request:

```json
{
  "target": "https://example.com/"
}
```

A caller that already belongs to a shared assessment may pass its UUID:

```json
{
  "target": "https://example.com/",
  "assessment_id": "9f8b7a8c-4a54-460c-b30c-0f2f1f20ad16"
}
```

When omitted, the application service creates an assessment UUID. The Behavior collector receives the ID explicitly and creates its own `collection_id`, as required by the common `CollectionEnvelope` contract.

## Pipeline

1. Secure Behavior collector (public HTTP(S) targets only).
2. `CollectionEnvelope` validation.
3. Behavior normalization.
4. Behavior feature engineering.
5. Behavior analysis and finding generation.
6. `carry_behavior_analysis` checks that analysis target/time belong to the same Behavior envelope.
7. A module-native API response returns both IDs, collection state, normalized observations, features and findings.

The common `CollectionEnvelope` is not modified. `normalized_data` and `analysis_result` stay `null` inside it.

## Kayıt ve erişim

API, analizin ardından ortak Supabase istemcisini alır. HTTP yanıtı veya yönlendirme
varsa `evidence_sources` içinde `http_observation` kodunu arar. Kaynak bulunamazsa
kayıt doğrulanamaz. Hiç HTTP gözlemi yoksa kaynak kimliği boş bırakılır.
`BehaviorResultRepository.save_result` mevcut `build_behavior_record` ile
013 ve 014 sözleşmelerindeki izinli alanları yazar. URL yolu, sorgu, sayfa başlığı,
ham başlık ve hata içeriği saklanmaz. Ortak evidence tablosuna satır eklenmez.

| persistence_status | Anlam |
| --- | --- |
| saved | Yeni veya birebir aynı satır doğrulandı. analysis_id döner. |
| failed | Bağlantı, kaynak, yazma veya geri okuma doğrulanamadı. |
| conflict | Aynı analiz veya toplama kimliğinde farklı kayıt bulundu. Üzerine yazılmadı. |
| not_attempted | Yalnızca servis çalıştı, kayıt denenmedi. |

HTTP 200 analiz yanıtı üretildiğini gösterir. Toplama kalitesi `collection_status`
ile ayrıdır. Başarısız toplama da kalite kaydı olarak saklanabilir.
Her yeni toplama ayrı bir collection_id üretir. Aynı assessment_id tekrar
kullanıldığında önceki analiz silinmez. UUIDv5 analiz kimliği collection_id
üzerinden türetilir. Aynı kaydın yeniden yazımı yeni satır oluşturmaz.
Zamanlar UTC'dir. observed_at toplama, analyzed_at analiz zamanıdır.

Repository `get`, `list_for_assessment` ve `list_for_host` ile sorgulanır.
Liste sırası analyzed_at ve ardından analysis_id azalan biçimdedir.
Varsayılan limit 20, aralık 1–100, offset en az 0'dır. Ortak servis anahtarı
kullanıcı sahipliği sağlamadığından herkese açık geçmiş rotası yoktur.

## Kayıtlı raporu açma

Behavior ekranında **Kayıtlı raporu aç** bölümünden teknik ayrıntılardaki
analiz veya assessment kimliğini girin. API anahtarı gerektiren
`GET /api/behavior/analyses` tek bir UUID parametresi kabul eder.
`analysis_id` tam kaydı, `assessment_id` o değerlendirmede en son kaydedilen
Behavior analizini getirir (önce analyzed_at, eşitlikte analysis_id azalan sırada).
Kayıt yoksa 404 döner. Yeni HTTP gözlemi veya kayıt yapılmaz.

Bu uç yalnızca kimlik ile tek kayıt okur. Ortak API anahtarı kullanıcı
sahipliğini doğrulamaz. Çok kullanıcılı erişim için ayrıca sahiplik denetimi
gerekir. Sayfa başlığı, ham başlıklar, yönlendirme adresleri ve serbest kanıt
metinleri saklanmaz. Bulgu başlıkları kayıtlı kodların güncel etiketleridir.

## HTTP risk puanı ve anomali

Aşama 8'deki ortak 0–100 ölçeğinde yüksek puan yüksek risk anlamına gelir.
Aşağıdaki Behavior ağırlıkları deneysel olup olasılık ifade etmez.

| Bulgu | Puan | Gerekçe |
| --- | ---: | --- |
| HTTPS_REDIRECT_DOWNGRADE | 50 | Güvenli başlayan bağlantı bir adımda aktarım korumasını kaybetti. |
| HTTPS_NOT_USED | 40 | Son yanıt şifresiz. Aynı aktarım riskini iki kez saymamak için düşüş varsa eklenmez. |
| HSTS_NOT_EFFECTIVE | 10 | HTTPS yanıtı gelecekteki bağlantıları HTTPS kullanmaya zorlamıyor. |
| CSP_MISSING | 5 | HTML belgesinde ek tarayıcı kaynak kısıtlaması gözlenmedi. |

`risk_score` benzersiz `risk_contributions` toplamıdır. Mevcut kurallarla
üst sınır 65'tir. Kısmi veya başarısız toplamada, durum kodu veya HTTPS
bilgisi yoksa skor null olur. Sıfır yalnızca değerlendirilen kurallarda
puan katkısı bulunmadığını gösterir. HTTP hata kodu puan getirmez.
`REDIRECT_REVISIT` önceki URL'ye birebir dönüşü işaretler. Oturum akışlarında
da görülebildiğinden puan eklemez. Geçmişe dayalı anomali modeli yoktur.

`to_behavior_module_result(response)` hesaplanan puanı ve gözlem zamanını taşır.
Sadece analysis nesnesi verilirse risk ve güven puanları boş kalır. Nihai
güvenilirlik puanını ortak Trust Engine hesaplar. 013 temel kayıt tablosunu kurar. 014 uygulandıktan sonra
`risk_score`, `risk_contributions` ve `score_model_version` da saklanır.
[Geçiş ve eski kayıt davranışı](behavior-risk-storage.md) ayrı belgelenmiştir.

## Arayüz ve doğrulama

Dashboard girdisi veya seçilmiş analiz alan adı Behavior açılırken önceden
doldurulur. Dashboard ortak assessment_id sağlamadığından Infrastructure
analiz kimliği gönderilmez. Göreli /api yolu Vite proxy üzerinden kullanılır.
HTTP(S) ve alan adı kabul edilir. Genel IP hedefleri için mevcut sunucu
kuralları geçerlidir. Özel ağlar ve standart dışı portlar reddedilir.

Sahte istemci ve HTTP yanıtlarıyla `python -m pytest tests -k behavior`
çalıştırılabilir. Frontend dizininde `npm test` ve `npm run build` kullanılır.
Canlı bağlantı, migration ve gerçek hedef performansı bu testlerin kapsamı dışındadır.

## Ortak assessment entegrasyonu

Orchestrator, yeni bir Behavior çalışması için aşağıdaki servisi bir kez çağırır.

```python
from app.services.behavior_assessment import execute_behavior_assessment

run = execute_behavior_assessment(
    target=request.target.get_secret_value(),
    assessment_id=assessment_id,
    module_run_id=module_run_id,
)
```

Servis senkrondur ve `AssessmentModuleRun` döndürür. Üst değerlendirme UUID’si
zorunludur. İsteğe bağlı `module_run_id` verilmezse servis yeni bir çalışma
UUID’si üretir. Aynı assessment kimliğiyle yapılan yeni çağrı yeni bir toplama
başlatır. Tekrar kontrolü çağırana aittir.

Daha önce alınmış bir `BehaviorAnalyzeResponse` varsa aynı modüldeki
`build_behavior_module_run(response, assessment_id=..., module_run_id=...,
started_at=..., completed_at=...)` kullanılır. Bu işlev UUID nesneleri ve saat
dilimi içeren çalışma zamanlarını alır. Ağ veya veritabanı çağrısı yapmaz.
Yabancı assessment kimliği ve tutarsız kayıt referansları reddedilir.

| Durum | execution_status | error_code |
| --- | --- | --- |
| Başarılı toplama | completed | null |
| Kısmi toplama veya normalizasyon | partial | collection_partial |
| Başarısız toplama | failed | collection_failed |
| Servis yanıt üretmeden hata verdi | failed | analysis_failed |
| Başarılı toplama, kayıt doğrulanamadı | completed | storage_failed |
| Başarılı toplama, kayıt çakıştı | completed | storage_conflict |

Toplama ve kayıt birlikte sorunluysa hata kodu toplama durumunu belirtir.
`persistence_status` kayıt sonucunu ayrıca taşır. Yanıt oluşmadığında kayıt
durumu `not_attempted` kalır ve toplama kimliği verilmez. Kayıtlı bir başarısız
toplamanın gerçek analiz ve toplama kimlikleri korunur.

Skor ve sürüm yeniden hesaplanmaz. Başarılı ancak puansız gözlemde veri
kalitesi `insufficient` olur. Ortak çalışma nesnesi hedefi, ham veriyi,
hata metnini veya bulgu içeriğini taşımaz.

## Ölçüm güveni ve kayıtlı kanıtlar

`confidence_score`, `confidence_checks` içindeki sekiz eşit kontrolün tamamlanma
yüzdesidir. En yakın tam sayıya yuvarlanır. Kontroller başarılı toplama, son
HTTP yanıtı, süre, protokol, doğrulanabilir yönlendirme zinciri, içerik türü
kontrolü, HSTS ve CSP ölçümleridir. Ölçülen sıfır süre ve yönlendirmesiz yanıt
geçerlidir. Başlığın kontrol edilip bulunmaması kapsamı azaltmaz. Ölçülmeyen
başlık eksik sayılmaz ve risk bulgusu üretmez. Örneğin yalnızca süre eksikse
7/8 kontrol ile güven 88 olur. Başarısız toplama ya da kullanılabilir hiçbir
yanıt veya yönlendirme yoksa güven null kalır. Risk modeli 1.0 değişmemiştir.

Yeni kayıtlar için önce 021_behavior_coverage_evidence.sql gerekir.
Behavior satırı eklenirken aynı işlemde aynı kimlikle bir analyses satırı ve
ortak findings ile evidence kayıtları oluşturulur. HTTP_NO_RESPONSE için
gözlem kanıtı yazılmaz. Yalnızca eşleşen veritabanı kimlikleri `references`
ve Assessment içinde gösterilir. Kaynak kimliği kanıt olarak kullanılmaz.
Kayıt hatasında analiz sonucu korunur. Eski raporlarda puan ve referanslar
geriye dönük üretilmez. Yeni kural eklerken tetikleyicideki güvenli kural
etiketlerini de güncelleyin.
