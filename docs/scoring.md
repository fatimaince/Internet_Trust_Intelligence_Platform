# Skor Modeli (sürüm 1.0)

> Bu dosya `python -m scripts.generate_scoring_docs` ile varsayılan yapılandırmadan üretilir; elle düzenlemeyin.

**Proje kararı:** Her iki skor da **0–100** aralığındadır. **Risk Score** incelenen altyapının risk düzeyidir (yüksek = daha riskli).
**Confidence Score** analiz sonucunun güvenilirlik düzeyidir (yüksek = daha güvenilir). İkisi birbirinden **bağımsız** hesaplanır:
Risk bulgulara, Confidence veri toplama/veri kalitesi sinyallerine dayanır. Tüm sayılar `ScoreConfig` ile ayarlanabilir; bu değerler
mutlak doğrular değil, belgelenmiş proje kararlarıdır ve gerçek veriyle kalibre edilmelidir. Diğer modüllerin ölçeği farklıysa entegrasyonda dönüştürülür.

## Risk Score
1. Bulgu puanı = severity puanı × kategori çarpanı × kural ağırlığı (`rule_weights`, varsayılan 1).
2. `info`, `data_quality` ve `characteristic` bulgular 0 puandır: **eksik veri ve nötr özellikler riski artırmaz**.
3. Aynı kanıtı paylaşan bulgular korelasyon grubunda toplanır; gruptan yalnızca en yüksek puan sayılır.
4. Bağımsız kanıtlar azalan getiriyle birleşir: `risk = 100 × (1 − Π(1 − puan_i/100))`.
5. Altyapı gözlemi yoksa (IP yok) skor **None** ve seviye `not_assessed`'dir; 0 verilmez çünkü 0 "güvenli" anlamına gelirdi.
6. Global IP'ler var ama hiç ASN verisi alınamadıysa değerlendirme `partial`'dır (skor eldeki kanıtlardan hesaplanır, Confidence tavanla sınırlanır).

| Severity | Puan |
|---|---|
| info | 0 |
| low | 10 |
| medium | 25 |
| high | 45 |
| critical | 70 |

| Kategori | Çarpan |
|---|---|
| indicator | 1.0 |
| anomaly | 0.75 |
| characteristic | 0.0 |
| data_quality | 0.0 |

| Korelasyon grubu | Bulgular |
|---|---|
| `non_routable_ip` | `NON_GLOBAL_IP_IN_PUBLIC_DNS`, `NON_GLOBAL_IP_NEWLY_APPEARED` |
| `asn_change` | `ASN_SET_REPLACED`, `IP_ASN_MAPPING_CHANGED` |

**Seviyeler:** `low` < 25 ≤ `medium` < 50 ≤ `high` < 75 ≤ `critical`.

## Confidence Score
Bileşen değerleri 0–1'dir; skor = Σ (etkin ağırlık × değer). Uygulanamayan bileşenler (ör. global IP yokken ASN kapsaması)
hariç tutulur ve kalan ağırlıklar toplam 100'e yeniden ölçeklenir.

| Bileşen | Ağırlık | Ne ölçer |
|---|---|---|
| `dns_resolution` | 20 | DNS durumu (resolved: 1.0, no_addresses: 0.4, nxdomain: 0.3, error: 0.0) |
| `asn_coverage` | 30 | Global IP'lerde ASN sorgusu başarı oranı |
| `metadata_completeness` | 10 | Başarılı ASN kayıtlarında eksik alan olmayanların oranı |
| `data_integrity` | 15 | Tutarsızlık/eksik kayıt oranı (1 − sorun/IP) |
| `temporal_context` | 15 | Baseline var: 1.0; yok: 0.3; istenmedi: bileşen dışı |
| `collection_completeness` | 10 | IP listesi sınırlandıysa 0.5; A/AAAA sorgusu hata verdiyse 0.6 |

| Değerlendirme durumu | Confidence tavanı |
|---|---|
| not_assessable | 20 |
| partial | 50 |

**Seviyeler:** `low` < 40 ≤ `medium` < 70 ≤ `high`.

## Önemli sınırlar
- Skorlar bir hüküm değil, kanıta dayalı sinyaldir; tek başına altyapı sinyalleri düşük puanlıdır (en yüksek varsayılan kural puanı 10).
- Yüksek Confidence, düşük risk anlamına gelmez; düşük risk de yüksek güven anlamına gelmez.
- Hosting/CDN kullanımı ve registry ülkesi puanlamada kullanılmaz.
