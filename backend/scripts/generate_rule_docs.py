"""docs/rules.md dosyasını kural kaydından üretir. Kullanım: python -m scripts.generate_rule_docs"""
from pathlib import Path

from app.infrastructure.analyzers.findings import SEVERITIES
from app.infrastructure.analyzers.rules import RULES, RULES_VERSION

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


def build() -> str:
    rows = [f"| `{r.code}` | {r.category} | {r.severity} | {r.description} | {r.title} |" for r in RULES]
    return HEAD + "\n".join(rows) + "\n"


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[2] / "docs" / "rules.md"
    out.write_text(build(), encoding="utf-8")
    print(f"Yazıldı: {out}")
