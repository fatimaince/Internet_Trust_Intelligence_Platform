# Ortak Assessment sözleşmesi v1

## Merkezi analiz

`POST /api/assessments` mevcut `X-API-Key` başlığını kullanır. Örnek istek gövdesi

```http
POST /api/assessments HTTP/1.1
Content-Type: application/json
X-API-Key: <api-key>

{"target": "https://example.com/path", "idempotency_key": "8dde45ee-08c1-4977-b188-85293357e5f2"}
```

Domain veya standart portlu HTTP(S) URL kabul edilir. Gizli bilgi içeren URL göndermeyin.
Merkezi servis tek bir assessment UUID’si üretir ve dört servisi ayrı iş parçacıklarında
çağırır. Domain ve Infrastructure hostname, Behavior ve Reputation URL girdisinde yol
ve sorguyu da alır. Fragment atılır. Yanıt yalnızca güvenli hostname ve ortak
`AssessmentDetail` alanlarını içerir. Tekil modül API’leri bağımsız çalışmaya devam eder.

Yanıt senkrondur. Modüllerin kendi zaman aşımı ayarları geçerlidir. HTTP 200 yanıtında
`status` ve her çalışma için `execution_status` ile `persistence_status` kontrol edilir.
Başka bir aktif modül analizi varsa bu kayıt yeni değerlendirmeye bağlanmaz, modül
`skipped` dönebilir. Ortak hedef rezervasyonu tüm worker'larda veritabanı üzerinden uygulanır. Ortak Trust Engine v1 dört modüle eşit başlangıç ağırlığı (0.25) verir. Ortak
risk/trust skoru yalnızca dört modülün de tamamlandığı, toplamanın başarılı olduğu,
veri kalitesinin yeterli olduğu ve risk puanının mevcut olduğu durumda hesaplanır.
Herhangi bir modül eksik, kısmi veya değerlendirilemez durumdaysa
`trust.status=not_assessable` döner; eksik modül sıfır risk olarak sayılmaz.
Risk skoru dört modülün ağırlıklı ortalaması, trust score ise 100 eksi risk
skorudur. Confidence yalnızca dört modülün tamamı açık confidence verdiğinde
hesaplanır; aksi halde null kalır. Model sürümü `1.0.0` eşit ağırlıklı baseline'dır
ve temsilî etiketli veriyle kalibrasyon gerektirir. Assessment snapshot'ı ve
reservation tamamlanması migration 018'de `finalize_assessment_bundle` RPC'siyle
tek transaction içinde kalıcı kaydedilir.

İsteğe bağlı `idempotency_key`, migration 018'de PostgreSQL transaction-scoped
advisory lock ile tüm worker ve instance'lar arasında yönetilir. Aynı anahtar ve
aynı hedef fingerprint'iyle tamamlanan sonuç beş dakika boyunca geçmiş kaydından
tekrar sunulur. Farklı hedefle aynı anahtar veya aynı hedefte aktif rezervasyon
409; global kapasite dolduğunda 429 döner. Bir saatlik lease süresi dolmuş
rezervasyonlar sonraki admission çağrısında temizlenir.

## Girdi ve kimlikler

`AssessmentCreateRequest.target` zorunlu, boş olmayan 1–2048 karakterlik domain veya URL girdisidir. TypeScript istemcisi düz metin gönderir. Python girdiyi `SecretStr` olarak tutar. Gerekli modül doğrulamalarına girdi sağlamak için `target.get_secret_value()` kullanılır. Maskelenmiş istek JSON'u çalıştırma girdisi olarak tekrar kullanılmaz. Hedef güvenlik kontrolleri modüllerde kalır.

İsteğe bağlı `idempotency_key` bir UUID’dir ve sonuçlara dahil edilmez.

Her çalışma üst kaydın `assessment_id` değerini taşır. Modül başına tek mantıksal çalışma bulunur. UUID biçimindeki çalışma, analiz ve toplama kimlikleri aynı değerlendirme içinde birbirinden ve üst kimlikten farklıdır. Ayrı bir istekte aynı hedefin kullanılması eski değerlendirmenin otomatik olarak seçilmesi için yeterli değildir.

## Geçmiş ve detay

- `GET /api/assessments?limit=20`: en yeni assessment özetlerini döndürür. Limit 1–100'dür.
- `GET /api/assessments/{assessment_id}`: modül snapshot'ları dahil tek assessment ayrıntısını döndürür. Kayıt bulunamazsa 404 gelir.
- Her iki endpoint de `X-API-Key` gerektirir ve `Cache-Control: no-store` döndürür.
- Assessment üst kaydı ve modül snapshot'ları tek transaction içinde `persist_assessment_bundle` RPC'siyle yazılır. Kayıt işlemi başarısızsa oluşturma endpoint'i 503 döndürür; kaydedilmemiş bir geçmiş varmış gibi davranmaz.
- Yalnızca normalize edilmiş hostname saklanır. Girilen URL'nin path, query ve fragment bölümleri saklanmaz.

Geçmişte `AssessmentSummary`, ayrıntıda aynı alanları ve `modules` listesini içeren `AssessmentDetail` kullanılır. Zamanlar saat dilimi içeren ISO 8601 metinleridir. UUID'ler JSON'da metindir. Tablolardaki varsayılanlar eksik bırakılabilen Python girdilerini gösterir. TypeScript çıktı tipleri varsayılanları ve null alanları dahil eden normal `model_dump(mode="json")` çıktısını bekler.

| Alan | Tip | Zorunluluk ve anlam |
|---|---|---|
| assessment_id | UUID | Zorunlu, genel değerlendirme |
| target_type | domain veya url | Zorunlu, ilk girdinin türü |
| display_target | metin | Zorunlu, küçük harfli ASCII/IDNA hostname. URL yolu, kullanıcı bilgisi, parametre ve fragment kabul edilmez |
| status | pending, running, completed, partial, failed | Zorunlu |
| started_at, completed_at | zaman veya null | Bekleyen işte ikisi de null. Çalışan işte başlangıç, terminal işte bitiş zorunlu. Atlanan modülün başlangıcı olmayabilir |
| trust | TrustSummary | Varsayılan not_calculated, skorlar null |
| error_code | kapalı kod kümesi veya null | Varsayılan null |
| modules | AssessmentModuleRun[] | Yalnız detayda zorunlu, en az bir çalışma |

Planlanan her modül listelenir. Hiç istenmeyen modüller atlanabilir. Dört modüllü Dashboard akışında çalıştırılamayan modül de durumuyla yer alır. Tüm çalışmalar tamamlanırsa completed, kullanılabilir sonuçlarla birlikte eksikler varsa partial, hiçbir kullanılabilir sonuç yoksa failed kullanılır. Bekleyen veya çalışan iş varken değerlendirme sonlandırılamaz.

## Modül çalışması

| Alan | Tip | Zorunluluk ve anlam |
|---|---|---|
| assessment_id, module_run_id | UUID | İkisi de zorunlu |
| module | domain, infrastructure, behavior, reputation | Zorunlu |
| execution_status | genel durumlar, timed_out veya skipped | Zorunlu |
| started_at, completed_at | zaman veya null | Üstteki zaman kuralları geçerli |
| analysis_id | UUID veya null | Yerel kayıt kimliği. saved için zorunlu |
| collection_ids | UUID[] | Varsayılan boş liste. Tek toplama için tek eleman, Infrastructure için birden fazla olabilir |
| collection_status | success, partial, failed veya null | Varsayılan null |
| persistence_status | not_attempted, saved, failed, conflict | Varsayılan not_attempted. Kayıt hatası geçerli analiz sonucunu silmez |
| data_quality | unknown, sufficient, partial, insufficient | Varsayılan unknown. Veri yeterliliği ağırlık veya confidence değildir |
| risk_score, confidence_score | sayı veya null | Varsayılan null, sonlu 0–100. Gerçek 0 korunur |
| score_model_version | metin veya null | Varsayılan null, modülün sürüm etiketi |
| finding_ids, evidence_ids | UUID[] | Varsayılan boş liste. Yalnız gerçek ve yetkili kayıt referansları |
| error_code | kapalı kod kümesi veya null | Varsayılan null, exception metni kabul edilmez |

Güvenli hata kodları `invalid_target`, `collection_failed`, `collection_partial`, `analysis_failed`, `timeout`, `unsupported_target`, `unavailable`, `storage_failed`, `storage_conflict` değerleridir. Kullanıcı açıklaması istemcide kod üzerinden seçilebilir.

Geçmiş detayı seçilen assessment, modül ve kayıt kimliğiyle okunur. Yeniden analiz başlatılmaz. Kimliği olmayan bulgu veya kanıt için sahte UUID üretilmez. Boş referans listesi, kayıtlı referans olmadığını gösterir. Bir kayıt bulunamıyorsa rapor eksik gösterilir. Ham envelope, exception, serbest açıklamalar, Evidence.raw ve URL doğrudan ortak geçmişe kopyalanmaz. Erişim ve kayıt sahipliği gelecekteki okuma katmanında doğrulanmalıdır.

## Skorlar

`TrustSummary.status` için not_calculated, not_assessable veya calculated kullanılır. İlk iki durumda risk_score, trust_score ve confidence_score null kalır. Calculated için en az bir risk veya güven skoru ve score_model_version gerekir. Tüm modül riskleri bilinmiyorsa genel skor kabul edilmez. Modülün kendi model sürümü ile ortak politika sürümü farklı alanlardır.

Eksik sonuç, başarısız toplama veya insufficient veri sıfır risk olarak taşınmaz. Başarısız Reputation toplamasında gerçekten üretilen confidence 0 korunabilir. Confidence hedefin güven skoru değildir. Kısmi modülün ürettiği geçerli puan değiştirilmeden iletilir. Genel değerlendirmeye uygunluğunu daha sonra ekip politikası belirler.

## Dört modülün uyarlanması

`AssessmentModuleRun.from_result` mevcut ModuleResult içinden modül adını ve puanları seçer. Aynı modül ve assessment'a ait envelope'ların collection_id değerlerini alır. Birden fazla farklı toplama durumu partial olarak temsil edilir. Ham içeriği dışarı taşımaz. ModuleResult tek başına assessment kimliği içermediği için sonuç ile kaydın gerçekten eşleşmesi adaptörün sorumluluğudur. Envelope bulunmuyorsa kayıtlı alanlar kullanılarak çalışma doğrudan kurulabilir.

- **Domain** — Ortak akışta `run_analysis` merkezi kimliği collector’a geçirir. Bağımsız çağrıda önceki yerel kimlik kullanımı korunur. Kayıtlı skorlar ve gerçek referanslar okunur.
- **Infrastructure** — `execute_infrastructure` yerel analiz ile çoklu collection, bulgu ve kanıt referanslarını taşır.
- **Behavior** — `execute_behavior_assessment` tek toplama ve kayıt girişiminden gelen sonucu aktarır. Ayrı bulgu ve kanıt satırları olmayan snapshot için referans listeleri boştur.
- **Reputation** — `run_reputation_analysis` aynı toplama sonucundan ModuleResult üretir. Migration 017 ile güvenli sonuç snapshot'ı `reputation_results` tablosuna kaydedilir; modülün gerçek `analysis_id` değeri ortak run'a taşınır. Ham sağlayıcı yanıtı ve URL path/query/fragment kaydedilmez.

## Doğrulanabilir örnekler

Bunlar test için kısaltılmış model girdileridir. Varsayılan alanlar serileştirmede eklenir. Genel skor hesaplanmamıştır.

### Başarılı dört modül

```json
{
  "assessment_id": "10000000-0000-4000-8000-000000000001",
  "target_type": "url",
  "display_target": "example.org",
  "status": "completed",
  "started_at": "2026-12-30T09:00:00Z",
  "completed_at": "2026-12-30T09:00:10Z",
  "modules": [
    {
      "assessment_id": "10000000-0000-4000-8000-000000000001",
      "module_run_id": "10000000-0000-4000-8000-000000000002",
      "module": "domain",
      "execution_status": "completed",
      "started_at": "2026-12-30T09:00:00Z",
      "completed_at": "2026-12-30T09:00:10Z"
    },
    {
      "assessment_id": "10000000-0000-4000-8000-000000000001",
      "module_run_id": "10000000-0000-4000-8000-000000000003",
      "module": "infrastructure",
      "execution_status": "completed",
      "started_at": "2026-12-30T09:00:00Z",
      "completed_at": "2026-12-30T09:00:10Z"
    },
    {
      "assessment_id": "10000000-0000-4000-8000-000000000001",
      "module_run_id": "10000000-0000-4000-8000-000000000004",
      "module": "behavior",
      "execution_status": "completed",
      "started_at": "2026-12-30T09:00:00Z",
      "completed_at": "2026-12-30T09:00:10Z",
      "collection_ids": [
        "10000000-0000-4000-8000-000000000007"
      ],
      "score_model_version": "1.0",
      "collection_status": "success",
      "risk_score": 0
    },
    {
      "assessment_id": "10000000-0000-4000-8000-000000000001",
      "module_run_id": "10000000-0000-4000-8000-000000000005",
      "module": "reputation",
      "execution_status": "completed",
      "started_at": "2026-12-30T09:00:00Z",
      "completed_at": "2026-12-30T09:00:10Z"
    }
  ]
}
```

### Kısmi değerlendirme

```json
{
  "assessment_id": "10000000-0000-4000-8000-000000000011",
  "target_type": "url",
  "display_target": "example.org",
  "status": "partial",
  "started_at": "2026-12-30T09:00:00Z",
  "completed_at": "2026-12-30T09:00:10Z",
  "modules": [
    {
      "assessment_id": "10000000-0000-4000-8000-000000000011",
      "module_run_id": "10000000-0000-4000-8000-000000000012",
      "module": "behavior",
      "execution_status": "partial",
      "started_at": "2026-12-30T09:00:00Z",
      "completed_at": "2026-12-30T09:00:10Z",
      "collection_ids": [
        "10000000-0000-4000-8000-000000000017"
      ],
      "score_model_version": "1.0",
      "collection_status": "partial",
      "error_code": "collection_partial"
    },
    {
      "assessment_id": "10000000-0000-4000-8000-000000000011",
      "module_run_id": "10000000-0000-4000-8000-000000000013",
      "module": "reputation",
      "execution_status": "failed",
      "started_at": "2026-12-30T09:00:00Z",
      "completed_at": "2026-12-30T09:00:10Z",
      "collection_status": "failed",
      "error_code": "collection_failed",
      "confidence_score": 0
    }
  ]
}
```

### Başarısız değerlendirme

```json
{
  "assessment_id": "10000000-0000-4000-8000-000000000021",
  "target_type": "url",
  "display_target": "example.org",
  "status": "failed",
  "started_at": "2026-12-30T09:00:00Z",
  "completed_at": "2026-12-30T09:00:10Z",
  "modules": [
    {
      "assessment_id": "10000000-0000-4000-8000-000000000021",
      "module_run_id": "10000000-0000-4000-8000-000000000022",
      "module": "reputation",
      "execution_status": "failed",
      "started_at": "2026-12-30T09:00:00Z",
      "completed_at": "2026-12-30T09:00:10Z",
      "collection_status": "failed",
      "error_code": "collection_failed",
      "confidence_score": 0
    }
  ]
}
```

## Ekip kararı bekleyenler

- Genel risk ve trust ilişkisi, kalibrasyon, ağırlıklar, veri eşiği, kısmi sonuçlar ve ortak kanıtların tekrar sayılmaması.
- Eşit ağırlıklı Trust Engine v1'in temsilî etiketli verilerle kalibrasyonu, ağırlıkların doğrulanması ve geriye dönük performans raporu.
- Kullanıcı sahipliği ve tenant izolasyonu. Şu an erişim ortak servis API anahtarıyla korunur; kullanıcı bazlı sahiplik henüz mevcut değildir.
- Lease süresinin gerçek üretim iş yükleri altında ölçülmesi ve uzun süren analizlerde yenileme/heartbeat eklenmesi.
- Eski Domain ve Infrastructure kayıtlarının güvenli ayrımı, tablo ilişkileri ve snapshot kapsamı.
- Kalıcı kimliği olmayan modül bulgularının nasıl referanslanacağı ve geçmişte gösterilecek güvenli alanlar.
- Zaman aşımı, atlanan modüller ve birden fazla koleksiyonun veri yeterliliğine etkisi.
