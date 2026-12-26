"""docs/features.md dosyasını feature şemasından üretir. Kullanım (backend klasöründe):
python -m scripts.generate_feature_docs"""
from pathlib import Path

from modules.infrastructure.features.schema import FEATURE_SCHEMA_VERSION, feature_definitions

TITLES = {"ip": "IP özellikleri", "asn": "ASN özellikleri", "network": "Ağ ve sağlayıcı özellikleri",
          "consistency": "Veri tutarlılığı özellikleri"}


def build() -> str:
    lines = [f"# Infrastructure Feature Şeması (sürüm {FEATURE_SCHEMA_VERSION})", "",
             "> Bu dosya `python -m scripts.generate_feature_docs` ile şemadan üretilir; elle düzenlemeyin.", "",
             "**İlkeler:** Yalnızca gözlemlenen özellikler; sağlayıcı türü (CDN/hosting) etiketi yok. Hesaplanamayan özellik `null`'dır "
             "(0 değildir); eksik veri ne güvenli ne riskli sayılır. `registry_country_*` alanları registry kaydıdır, "
             "IP'nin fiziksel konumu değildir. Özellikler tek başına risk kanıtı değildir; yorumlama Aşama 6–8'dedir.", ""]
    defs = feature_definitions()
    for group, title in TITLES.items():
        lines += [f"## {title} (`{group}.*`)", "", "| Özellik | Tür | Null olabilir | Açıklama |", "|---|---|---|---|"]
        for d in (x for x in defs if x["group"] == group):
            lines.append(f"| `{d['name']}` | {d['type']} | {'evet' if d['nullable'] else 'hayır'} | {d['description']} |")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[2] / "docs" / "features.md"
    out.write_text(build(), encoding="utf-8")
    print(f"Yazıldı: {out}")
