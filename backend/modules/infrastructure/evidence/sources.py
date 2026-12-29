"""Evidence Source Management: kaynakların kayıt defteri ve kullanım özeti."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from app.database.repositories import EvidenceSourceRepository

DNS = "dns"
CYMRU = "team_cymru_dns"
HISTORY = "analysis_history"

SOURCE_DEFINITIONS = [
    dict(code=DNS, name="DNS Resolver",
         description="Domain için A/AAAA kayıtları (dnspython ile sistem/yapılandırılmış çözümleyici).",
         requires_api_key=False),
    dict(code=CYMRU, name="Team Cymru IP-to-ASN (DNS)",
         description="IP -> BGP origin ASN/prefix/registry ve AS açıklaması. Ülke kodu registry verisidir, geolocation değildir.",
         base_url="origin.asn.cymru.com", terms_url="https://www.team-cymru.com/ip-asn-mapping", requires_api_key=False,
         rate_limit_note="Ücretsiz topluluk hizmeti; DNS arayüzü, /24-/64 toplulaştırma, veri 4 saatte bir yenilenir."),
    dict(code=HISTORY, name="Önceki analizler (iç kayıt)",
         description="Aynı domain'in daha önce kaydedilmiş analizleri. Veriler özgün olarak dns/team_cymru_dns kaynaklarından gelmiştir; "
                     "bu kaynak yalnızca karşılaştırma (baseline) kanıtlarını işaretler.",
         requires_api_key=False),
]


def ensure_sources(client: Any) -> dict[str, str]:
    """Tüm kaynakları kayıt defterine (idempotent) ekler/günceller; code -> id döndürür."""
    repo = EvidenceSourceRepository(client)
    return {d["code"]: repo.register(**d)["id"] for d in SOURCE_DEFINITIONS}


def resolve_source_ids(client: Any, codes: Iterable[str] = (DNS, CYMRU, HISTORY)) -> dict[str, str]:
    repo = EvidenceSourceRepository(client)
    out = {}
    for code in codes:
        row = repo.get_by_code(code)
        if not row:
            raise LookupError(f"'{code}' kaynağı evidence_sources tablosunda yok; migration 006, 008 ve 012'yi çalıştırın "
                              "veya ensure_sources() kullanın.")
        out[code] = row["id"]
    return out


def _iso(v) -> str:
    return v.isoformat() if isinstance(v, datetime) else str(v)


def summarize_sources(items: Iterable[dict]) -> list[dict]:
    """Kanıt satırlarından kaynak kullanım özeti: hangi kaynak, kaç kanıt, kaç farklı varlık, ilk/son gözlem zamanı.
    items: {'source_code', 'entity', 'observed_at'} anahtarlı sözlükler (EvidenceDraft.to_row() veya DB satırı + kaynak kodu)."""
    acc: dict[str, dict] = {}
    for it in items:
        a = acc.setdefault(it["source_code"], {"source_code": it["source_code"], "evidence_count": 0,
                                               "entities": set(), "first_observed_at": None, "last_observed_at": None})
        a["evidence_count"] += 1
        a["entities"].add(it["entity"])
        t = _iso(it["observed_at"])
        a["first_observed_at"] = t if a["first_observed_at"] is None else min(a["first_observed_at"], t)
        a["last_observed_at"] = t if a["last_observed_at"] is None else max(a["last_observed_at"], t)
    return [{**{k: v for k, v in a.items() if k != "entities"}, "entity_count": len(a["entities"])}
            for _, a in sorted(acc.items())]
