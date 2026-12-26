"""docs/rules.md dosyasını kural kaydından üretir. Kullanım: python -m scripts.generate_rule_docs"""
from pathlib import Path

from modules.infrastructure.analyzers.findings import SEVERITIES
from modules.infrastructure.analyzers.rules import RULES, RULES_VERSION
from modules.infrastructure.anomaly.detector import ANOMALY_RULES

HEAD = f"""# Infrastructure Analiz Kuralları (sürüm {RULES_VERSION})

> Bu dosya `python -m scripts.generate_rule_docs` ile kural kaydından üretilir; elle düzenlemeyin.

## Severity felsefesi (proje kararı, Aşama 8'de skorla birlikte gözden geçirilecek)
- Geçerli düzeyler: {', '.join(SEVERITIES)}.
- Veri eksikliği ve tek başına belirsiz durumlar **info** düzeyindedir. Eksik veri güvenli ya da riskli sayılmaz.
- Yalnızca açık tutarsızlıklar **low** olur. Varsayılan kural setinde low üstü severity yoktur: tek bir altyapı sinyali
  yüksek risk kanıtı değildir; yükseltme, birden çok bağımsız kanıtın birleşimiyle (Aşama 7-8) yapılır.
- Hosting/CDN kullanımı, IP geolocation ve registry ülkesi risk kanıtı olarak kullanılmaz.
- Eşikler ve severity değerleri `AnalyzerConfig` ile kod değiştirmeden ayarlanabilir.

## Kategoriler
`data_quality` (veri kullanılabilirliği/bütünlüğü), `characteristic` (nötr altyapı özelliği),
`indicator` (açık tutarsızlık; düşük düzey), `anomaly` (Aşama 7).

## Kurallar
| Kod | Kategori | Varsayılan severity | Koşul | Başlık |
|---|---|---|---|---|
"""


ANOMALY_HEAD = """
## Anomali kuralları (geçmiş karşılaştırması)
Aynı domain'in önceki, tamamlanmış ve DNS'i çözülmüş analiziyle (baseline) karşılaştırır. İlkeler:
- Her değişim saldırı değildir (CDN/hosting geçişi, yük dengeleme, DNS yönetimi, çözümleyici farkı yaygındır); anomali bulguları
  yalnızca info/low düzeydedir ve gerekçelerinde meşru açıklamalar yer alır.
- Baseline yoksa veya `max_baseline_age_days` (90 gün) sınırından eskiyse anomali iddia edilmez; yalnızca `NO_BASELINE` (info) üretilir.
- Mevcut analizde veri yoksa (DNS hatası) yapay "her şey kayboldu" değişimi üretilmez; DNS hatası olan analizler baseline olarak kullanılmaz.
- Her bulgu baseline analiz kimliğini, gözlem zamanını ve iki gözlem arasındaki süreyi (`elapsed_hours`) taşır.
- Eşikler (`flux_*`, `ip_count_change_*`, `ttl_drop_*`) `AnalyzerConfig` ile ayarlanır.

| Kod | Kategori | Varsayılan severity | Anomali mi | Koşul | Başlık |
|---|---|---|---|---|---|
| `NO_BASELINE` | data_quality | info | hayır | Kullanılabilir önceki analiz yok/çok eski | Karşılaştırma için baseline yok |
"""


def build() -> str:
    rows = [f"| `{r.code}` | {r.category} | {r.severity} | {r.description} | {r.title} |" for r in RULES]
    arows = [f"| `{r.code}` | {r.category} | {r.severity} | {'evet' if r.is_anomaly else 'hayır'} | {r.description} | {r.title} |"
             for r in ANOMALY_RULES]
    return HEAD + "\n".join(rows) + "\n" + ANOMALY_HEAD + "\n".join(arows) + "\n"


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[2] / "docs" / "rules.md"
    out.write_text(build(), encoding="utf-8")
    print(f"Yazıldı: {out}")
