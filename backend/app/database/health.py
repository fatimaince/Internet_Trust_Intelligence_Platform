"""Veritabanı bağlantısı ve migration'ların uygulanıp uygulanmadığının kontrolü."""

REQUIRED_TABLES = (
    "evidence_sources",
    "analyses",
    "ip_addresses",
    "asn_records",
    "infrastructure_features",
    "collection_errors",
    "findings",
    "evidence",
    "collection_envelopes",
    "behavior_results",
    "assessment_records",
    "assessment_module_runs",
    "assessment_reservations",
    "reputation_results",
)


def check_database(client) -> dict:
    tables: dict[str, str] = {}
    for name in REQUIRED_TABLES:
        try:
            client.table(name).select("*").limit(1).execute()
            tables[name] = "ok"
        except Exception as exc:  # noqa: BLE001 - her tablo için ayrı sonuç raporlanır
            tables[name] = f"error: {type(exc).__name__}: {str(exc)[:200]}"
    return {"ok": all(v == "ok" for v in tables.values()), "tables": tables}
