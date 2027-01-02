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
Aynı hedef için aktif assessment rezervasyonu varsa yeni çalışma başlatılmaz.
Admission ve idempotency kararları migration 018'deki PostgreSQL RPC'leriyle tüm
backend worker/instance'larında ortak yürütülür.

Trust Engine v1.2, aynı assessment'a ait dört modül çalışmasını bekler ve her birine
0.25 ağırlık verir. Dört modül de `completed`, `success`, `sufficient` ise ve risk
skoru varsa tam skor üretilir (`score_model_version=1.2.0`). Bu koşul sağlanmaz ama en
az üç modülün risk skoru varsa geçici skor üretilir (`1.2.0-provisional`). Risk skoru
olmayan modül sıfır risk sayılmaz; ağırlığı diğerlerine dağıtılır ve confidence
hesabına 0 olarak girer. Üçten az modülde `trust.status=not_assessable` olur.
Reputation riski 60 veya üstündeyse aggregate risk onun altına düşmez; temiz modüller
bilinen bir tehdidi ortalamada gizleyemez. Diğer modüller için alt sınır yoktur.
Trust score, 100 eksi aggregate risk'tir. Kullanılan modüllerden biri confidence
bildirmediyse ortak confidence null kalır. Eski sürümlü kayıtlar değişmez.
Eşit ağırlıklı politika temsilî etiketli veriyle henüz
kalibre edilmemiştir. Her değerlendirme güvenli snapshot olarak kalıcı kaydedilir.

İsteğe bağlı `idempotency_key` PostgreSQL'de saklanır. Aynı anahtar ve aynı hedef
ile tamamlanmış sonuç beş dakika içinde saklanan assessment kaydından replay edilir.
Aynı anahtarın başka bir hedefle kullanılması veya aynı hedef için hâlen çalışan bir
rezervasyon bulunması 409 döner. Global kapasite doluysa 429 döner. Rezervasyon
lease süresi 15 dakikadır; heartbeat analiz sürerken her 4 dakikada yeniler ve geçici RPC hatalarında 30 saniyelik aralıklarla tekrar dener. Süresi dolmuş lease yeniden canlandırılmaz.

## Girdi ve kimlikler

`AssessmentCreateRequest.target` zorunlu, boş olmayan 1–2048 karakterlik domain veya URL girdisidir. TypeScript istemcisi düz metin gönderir. Python girdiyi `SecretStr` olarak tutar. Gerekli modül doğrulamalarına girdi sağlamak için `target.get_secret_value()` kullanılır. Maskelenmiş istek JSON'u çalıştırma girdisi olarak tekrar kullanılmaz. Hedef güvenlik kontrolleri modüllerde kalır.

İsteğe bağlı `idempotency_key` bir UUID’dir ve sonuçlara dahil edilmez.

Her çalışma üst kaydın `assessment_id` değerini taşır. Modül başına tek mantıksal çalışma bulunur. UUID biçimindeki çalışma, analiz ve toplama kimlikleri aynı değerlendirme içinde birbirinden ve üst kimlikten farklıdır. Ayrı bir istekte aynı hedefin kullanılması eski değerlendirmenin otomatik olarak seçilmesi için yeterli değildir.

## Geçmiş ve detay

- `GET /api/assessments?limit=20`: en yeni assessment özetlerini döndürür. Limit 1–100'dür.
- `GET /api/assessments/{assessment_id}`: modül snapshot'ları dahil tek assessment ayrıntısını döndürür. Kayıt bulunamazsa 404 gelir.
- Her iki endpoint de `X-API-Key` gerektirir ve `Cache-Control: no-store` döndürür.
- Assessment üst kaydı, modül snapshot'ları ve rezervasyonun tamamlanması `finalize_assessment_bundle` RPC'siyle tek PostgreSQL transaction'ında yazılır. Kayıt işlemi başarısızsa oluşturma endpoint'i 503 döndürür; kaydedilmemiş bir geçmiş varmış gibi davranmaz.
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

`TrustSummary.status` için not_calculated, not_assessable veya calculated kullanılır. İlk iki durumda risk_score, trust_score ve confidence_score null kalır. Calculated sonucu aynı assessment'a ait dört çalışmadan en az üçünün risk skoru olduğunda üretilir. Dört modül eksiksiz değilse sürüm `1.2.0-provisional` olur ve arayüz bunu geçici skor olarak gösterir. Modülün kendi model sürümü ile ortak politika sürümü farklı alanlardır.

Eksik sonuç, başarısız toplama veya insufficient veri sıfır risk olarak taşınmaz. Confidence hedefin güven skoru değildir; eksik modül ortak confidence değerini düşürür.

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
