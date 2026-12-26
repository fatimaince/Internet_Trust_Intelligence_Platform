"""Infrastructure evidence source identifiers and public source metadata.

This module is intentionally database-independent so the core Infrastructure
algorithms can use evidence source identifiers without importing the API layer.
"""

DNS = "dns"
CYMRU = "team_cymru_dns"
HISTORY = "analysis_history"

SOURCE_DEFINITIONS = [
    dict(
        code=DNS,
        name="DNS Resolver",
        description="Domain için A/AAAA kayıtları (dnspython ile sistem/yapılandırılmış çözümleyici).",
        requires_api_key=False,
    ),
    dict(
        code=CYMRU,
        name="Team Cymru IP-to-ASN (DNS)",
        description="IP -> BGP origin ASN/prefix/registry ve AS açıklaması. Ülke kodu registry verisidir, geolocation değildir.",
        base_url="origin.asn.cymru.com",
        terms_url="https://www.team-cymru.com/ip-asn-mapping",
        requires_api_key=False,
        rate_limit_note="Ücretsiz topluluk hizmeti; DNS arayüzü, /24-/64 toplulaştırma, veri 4 saatte bir yenilenir.",
    ),
    dict(
        code=HISTORY,
        name="Önceki analizler (iç kayıt)",
        description=(
            "Aynı domain'in daha önce kaydedilmiş analizleri. Veriler özgün olarak dns/team_cymru_dns "
            "kaynaklarından gelmiştir; bu kaynak yalnızca karşılaştırma (baseline) kanıtlarını işaretler."
        ),
        requires_api_key=False,
    ),
]
