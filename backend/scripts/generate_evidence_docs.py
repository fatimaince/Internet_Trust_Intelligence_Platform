"""docs/evidence.md dosyasını kaynak tanımlarından ve kanıt tablosundan üretir. Kullanım: python -m scripts.generate_evidence_docs"""
from pathlib import Path

from modules.infrastructure.evidence.builder import EVIDENCE_KINDS
from modules.infrastructure.evidence.sources import SOURCE_DEFINITIONS

KIND_DESC = {
    "domain_dns": "Alan adı düzeyinde DNS sonucu (durum, IPv4/IPv6 sayıları, toplama hataları)",
    "ip_dns": "İlgili IP'nin DNS kaydı (sorgu, tip, cevap, TTL, adres kategorisi)",
    "ip_asn": "IP'nin Team Cymru kaydı (sorgu adı, ham TXT satırı, ayrıştırılmış alanlar)",
    "asn": "ASN düzeyinde özet (IP sayısı, prefix'ler, registry, ham AS açıklama satırı)",
    "baseline": "Geçmiş karşılaştırma kanıtı (kaynak: analysis_history)",
}


def build() -> str:
    src = "\n".join(f"| `{d['code']}` | {d['name']} | {d.get('terms_url') or '—'} | {d['description']} |" for d in SOURCE_DEFINITIONS)
    kinds = "\n".join(f"| `{k}` | {v} |" for k, v in KIND_DESC.items())
    rules = "\n".join(f"| `{c}` | {', '.join(f'`{k}`' for k in ks)} |" for c, ks in EVIDENCE_KINDS.items())
    return f"""# Evidence ve Source Management

> Bu dosya `python -m scripts.generate_evidence_docs` ile üretilir; elle düzenlemeyin.

Her bulgu en az bir kanıta (evidence) bağlıdır. Kanıt şu soruları yanıtlar: **hangi kaynaktan** (`source`), **ne zaman**
(`observed_at`, `collected_at`), **hangi varlık için** (`entity`: IP, `AS<n>` veya domain), **ne gözlendi** (`description`, `raw`).

## Zaman alanları
- `observed_at`: kaynağa sorulduğu an. ASN verisi önbellekten geldiyse özgün sorgu zamanı korunur; baseline kanıtlarında önceki analizin zamanı.
- `collected_at`: kanıt kaydının oluşturulduğu an (analiz zamanı).

## Severity
Kanıt severity'si desteklediği bulgunun severity'sidir. Baseline (geçmiş) kanıtları bağlam olduğundan `info`'dur.

## Ham veri (`raw`) politikası
Yalnızca bulguyu doğrulamaya yetecek minimum veri saklanır: DNS cevabı, Team Cymru'nun ham TXT satırı ve sorgu adı, ayrıştırılmış alanlar.
Tüm yanıtlar veya tüm toplama sonucu saklanmaz. Bulgu başına en fazla 10 kanıt tutulur; fazlası tek bir "N ek kanıt gösterilmedi" kaydıyla
belirtilir. Metinler 300 karaktere kırpılır.

## Kaynaklar (`evidence_sources`)
| Kod | Ad | Kullanım şartları | Açıklama |
|---|---|---|---|
{src}

Kaynak kullanım özeti (`summarize_sources`): kaynak başına kanıt sayısı, farklı varlık sayısı, ilk ve son gözlem zamanı.

## Kanıt türleri
| Tür | İçerik |
|---|---|
{kinds}

## Kural → kanıt türleri
Her kural kodu için kanıt türü tanımlıdır; yeni kural eklenirken bu tablo da güncellenmelidir (bir test bunu zorunlu kılar).

| Kural | Kanıt türleri |
|---|---|
{rules}
"""


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[2] / "docs" / "evidence.md"
    out.write_text(build(), encoding="utf-8")
    print(f"Yazıldı: {out}")
