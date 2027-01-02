# Reputation Analiz Modülü

## Amaç
Bir domain, URL veya IP adresinin tehdit istihbaratı kaynaklarındaki kayıtlarını toplar,
bulgulara dönüştürür ve açıklanabilir bir risk ile güvenilirlik puanı üretir.
Kaynaklarda kayıt bulunmaması hedefin güvenli olduğunu kanıtlamaz.

## Akış
Hedef doğrulama (`app/services/reputation_analysis.py`) → toplama (`modules/reputation/collector.py`) →
temizleme (`cleaner.py`) → özellik çıkarımı (`feature_engineering.py`) → kurallar (`analyzers/`) →
geçmişle karşılaştırma (`anomaly/`) → puanlama (`scoring/`) → kanıt (`evidence/`) → kayıt.

## Hedef kuralları
- Yalnızca domain, genel IP ve HTTP(S) URL kabul edilir. İç ağ ve özel IP adresleri reddedilir.
- Kullanıcı adı, parola, token gibi hassas parametre taşıyan URL'ler sorgulanmadan reddedilir.
- Hedef, harici kaynaklara gönderilir.

## Kaynaklar ve karar eşikleri
| Kaynak | Hedef | Karar |
|---|---|---|
| VirusTotal | Domain, URL, IP | En az 3 motor zararlı derse `malicious`. Zararlı ve şüpheli diyen motorların toplamı en az 2 ise `suspicious`. 1 ise puanlanmaz, zayıf uyarı olarak gösterilir. 180 günden eski temiz tarama `unknown` sayılır. |
| AbuseIPDB | Yalnızca IP | Puan 50 ve üstü `malicious`, 25–49 `suspicious`, 1–24 `unknown` ve zayıf uyarı. Beyaz listedeki veya raporu olup puanı 0 kalan IP `harmless`, hiç raporu olmayan IP `unknown`. |
| URLhaus | Domain, URL, IP | Yalnızca birebir aynı URL hâlâ yayındaysa `malicious`, diğer durumlarda `unknown`. |
| OpenPhish | Domain, URL, IP | Yalnızca birebir aynı URL listedeyse `malicious`, diğer durumlarda `unknown`. |
| AlienVault OTX | Domain, URL, IP | Beyaz liste hedefin kendisini kapsıyorsa `harmless`, aksi halde `unknown`. Kampanya ilişkisi (pulse) tek başına karar değildir. |

- Anahtarlar `backend/.env` dosyasından okunur: `URLHAUS_AUTH_KEY`, `VIRUSTOTAL_API_KEY`,
  `OTX_API_KEY`, `ABUSEIPDB_API_KEY`. OpenPhish anahtar istemez.
- Hedef türünü destekleyen bir kaynağın anahtarı yoksa toplama `partial` olur.
- VirusTotal istekleri arasında en az 15 saniye bırakılır. OpenPhish listesi 1 saat önbellekte tutulur.
  İkisi de aynı sunucu işlemindeki analizler arasında paylaşılır.

- VirusTotal bir sayfayı tanımıyorsa sitesi de sorgulanır. Site `malicious` veya `suspicious` ise sayfa
  `suspicious` sayılır. Sitenin temiz olması sayfayı temiz göstermez.
- Kaynaklar aynı anda sorgulanır. Toplam süre 60 saniyedir, yetişemeyen kaynak olmadan devam edilir.

Toplama durumu: uygun kaynakların hepsi yanıt verirse `success`, bir kısmı verirse `partial`,
hiçbiri vermezse `failed`.

## Kurallar (sürüm 1.3.0)
| Kod | Önem | Risk ağırlığı |
|---|---|---:|
| `REP_MULTIPLE_MALICIOUS` | critical | 85 |
| `REP_MALICIOUS_VERDICT` | high | 65 |
| `REP_MALWARE_DETECTED` | high | 65 |
| `REP_PHISHING_DETECTED` | high | 60 |
| `REP_SUSPICIOUS_VERDICT` | medium | 35 |
| `REP_BLACKLIST_MATCH` | medium | 30 |
| `REP_VERDICT_CONFLICT` | info | – |
| `REP_WEAK_SIGNAL` | info | – |
| `REP_SITE_VERDICT` | info | – |
| `REP_OUTDATED_SCAN` | info | – |
| `REP_CONTEXT_ONLY` | info | – |
| `REP_INSUFFICIENT_DATA` | info | – |
| `REP_PARTIAL_COLLECTION` | info | – |

## Risk puanı (model sürümü 1.1.0)
Risk 0–100 arasındadır, yüksek değer daha risklidir.

`risk = 100 × (1 − Π(1 − ağırlık / 100))`

- Yalnızca bağımsız olduğu kanıtla doğrulanan bulgular birleştirilir. Örneğin 65 ve 30 ağırlıklı iki bulgu
  doğrulanırsa `75,5` üretir.
- Aynı olayı anlatan bulgular bir kez sayılır. Hiçbir bulgunun bağımsızlığı doğrulanamıyorsa yalnızca en yüksek
  ağırlıklı bulgu puanlanır.
- Yalnızca hedefin kendisine ait ve güncel kanıt puanlanır. Bir domainde zararlı bir sayfa bulunması
  domainin kendisine risk puanı eklemez, bilgi olarak gösterilir.
- Tehdit bulgusu yokken en az bir kaynak `harmless` derse risk `0` olur.
- Hiçbir kaynak bilinen bir karar vermezse veya toplama başarısızsa risk boş kalır. Boş değer `0` demek değildir.

## Güvenilirlik puanı
Riskten bağımsızdır ve verinin ne kadar eksiksiz olduğunu gösterir.

| Bileşen | Ağırlık |
|---|---:|
| Yanıt veren kaynak oranı | 30 |
| Bilinen karar oranı | 25 |
| Kararların tutarlılığı | 20 |
| Kanıt kaynağının izlenebilirliği | 15 |
| Kesin karar veren kaynak çeşitliliği | 10 |

Hesaplanamayan bileşenin ağırlığı diğerlerine dağıtılır. Üst sınırlar: yalnızca bir kaynağın kararı
biliniyorsa 60, kısmi toplamada 70, karar yok ama gösterge varsa 40, kullanılabilir veri yoksa 0.

Örnek: dört kaynak yanıt verir, ikisi `harmless`, ikisi `unknown` derse
`30 + 12,5 + 20 + 15 + 5 = 82,5`.

## Geçmiş ve anomali
Aynı hedefin son 30 gündeki en fazla 5 uygun kaydı incelenir. Yeni zararlı karar, zararlı oranında en az
0,50 artış, yeni kara liste, phishing veya malware göstergesi ve yeni karar çelişkisi bildirilir.
Anomaliler risk puanını değiştirmez.

- Gerekli tablolar: migration `017` ve `019` ([database.md](database.md)).
- `REPUTATION_HISTORY_KEY` tanımlı değilse domain ve IP'lerde yalnızca kaynak kararları karşılaştırılır,
  URL'ler karşılaştırılmaz. Anahtar ekipte aynı, `API_KEY` değerinden farklı olmalıdır.
- Geçmişin okunamaması veya kaydın başarısız olması analizi durdurmaz.
- Ham kaynak yanıtları, anahtarlar, URL yolu ve ayrıntılı kanıtlar saklanmaz.

## API (`/api/reputation`, `X-API-Key` gerekli)
| Yöntem | Yol | Açıklama |
|---|---|---|
| POST | `/analyze` | `{"target": "example.com"}`; analizi çalıştırır |
| GET | `/history` | Geçmiş (`target`, `limit`) ve önceki sonuçla fark |
| GET | `/analyses/{analysis_id}` | Kayıtlı sonucun güvenli özeti |

Karşılaştırma durumları [api.md](api.md) içinde açıklanır.

## Ortak puana etkisi
Trust Engine, Reputation'ı diğer modüllerle eşit (0,25) ağırlıkla kullanır. Toplama kısmi ise veya risk
boşsa, en az üç modülün riski bulunduğunda geçici skor üretilir. Reputation riski boşsa arayüz, puanın
olduğundan iyi görünebileceğini belirtir. Ayrıntı: [assessment-contract.md](assessment-contract.md).

## Test
Proje kökünden: `python -m pytest tests/ -k reputation`

## Bilinen sınırlar
- Tanınmayan sayfalarda VirusTotal'a ikinci istek gider, kota beklemesi analizi uzatabilir.
- Kaynakların hiç tanımadığı hedeflerde risk boş kalır.
- Herkesin dosya yükleyebildiği sitelerde bulunan zararlı içerik sitenin puanını değiştirmez, bilgi olarak gösterilir.
- Ağırlıklar ve eşikler etiketli bir veri kümesiyle kalibre edilmemiştir.
- Ayrıntılı kanıtlar saklanmadığı için eski analizler yalnızca bulgu özetiyle açılır.
