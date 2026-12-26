"""docs/scoring.md dosyasını varsayılan ScoreConfig'ten üretir. Kullanım: python -m scripts.generate_scoring_docs"""
from pathlib import Path

from modules.infrastructure.scoring.config import SCORE_MODEL_VERSION, ScoreConfig


def build() -> str:
    c = ScoreConfig()
    rb, cb = c.risk_level_bounds, c.confidence_level_bounds
    sev = "\n".join(f"| {k} | {v} |" for k, v in c.severity_points.items())
    cat = "\n".join(f"| {k} | {v} |" for k, v in c.category_multipliers.items())
    grp = "\n".join(f"| `{g}` | {', '.join(f'`{x}`' for x in codes)} |" for g, codes in c.correlation_groups.items())
    cw = "\n".join(f"| `{k}` | {v} |" for k, v in c.confidence_weights.items())
    caps = "\n".join(f"| {k} | {v} |" for k, v in c.confidence_caps.items())
    dns = ", ".join(f"{k}: {v}" for k, v in c.dns_status_values.items())
    return f"""# Skor Modeli (sürüm {SCORE_MODEL_VERSION})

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
{sev}

| Kategori | Çarpan |
|---|---|
{cat}

| Korelasyon grubu | Bulgular |
|---|---|
{grp}

**Seviyeler:** `low` < {rb[0]} ≤ `medium` < {rb[1]} ≤ `high` < {rb[2]} ≤ `critical`.

## Confidence Score
Bileşen değerleri 0–1'dir; skor = Σ (etkin ağırlık × değer). Uygulanamayan bileşenler (ör. global IP yokken ASN kapsaması)
hariç tutulur ve kalan ağırlıklar toplam 100'e yeniden ölçeklenir.

| Bileşen | Ağırlık | Ne ölçer |
|---|---|---|
| `dns_resolution` | {c.confidence_weights['dns_resolution']} | DNS durumu ({dns}) |
| `asn_coverage` | {c.confidence_weights['asn_coverage']} | Global IP'lerde ASN sorgusu başarı oranı |
| `metadata_completeness` | {c.confidence_weights['metadata_completeness']} | Başarılı ASN kayıtlarında eksik alan olmayanların oranı |
| `data_integrity` | {c.confidence_weights['data_integrity']} | Tutarsızlık/eksik kayıt oranı (1 − sorun/IP) |
| `temporal_context` | {c.confidence_weights['temporal_context']} | Baseline var: 1.0; yok: {c.baseline_missing_value}; istenmedi: bileşen dışı |
| `collection_completeness` | {c.confidence_weights['collection_completeness']} | IP listesi sınırlandıysa {c.truncated_value}; A/AAAA sorgusu hata verdiyse {c.partial_dns_failure_value} |

| Değerlendirme durumu | Confidence tavanı |
|---|---|
{caps}

**Seviyeler:** `low` < {cb[0]} ≤ `medium` < {cb[1]} ≤ `high`.

## Önemli sınırlar
- Skorlar bir hüküm değil, kanıta dayalı sinyaldir; tek başına altyapı sinyalleri düşük puanlıdır (en yüksek varsayılan kural puanı 10).
- Yüksek Confidence, düşük risk anlamına gelmez; düşük risk de yüksek güven anlamına gelmez.
- Hosting/CDN kullanımı ve registry ülkesi puanlamada kullanılmaz.
"""


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[2] / "docs" / "scoring.md"
    out.write_text(build(), encoding="utf-8")
    print(f"Yazıldı: {out}")
