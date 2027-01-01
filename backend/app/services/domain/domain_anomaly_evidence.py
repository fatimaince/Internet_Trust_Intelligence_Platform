"""Dış kaynağa dayanan Domain anomalileri için kanıt üretir."""

from modules.domain.evidence.helpers import get_collection_metadata
from modules.domain.evidence.models import EvidenceDraft
from modules.domain.evidence.normalizers import build_source_raw

# Alan adının yazımından çıkan anomalilerin dış kaynağı yoktur; kanıt üretilmez.
_PREFIXES = (
    ("CT_", "certificate_transparency"),
    ("DNS_", "dns"),
    ("TLS_", "tls"),
    ("NEW_DOMAIN_CERTIFICATE", "certificate_transparency"),
    ("NEW_DOMAIN", "rdap"),
    ("DOMAIN_EXPIRATION", "rdap"),
)


def build_anomaly_evidence(collection_result: dict, anomalies: list) -> list:
    if not anomalies:
        return []

    metadata = get_collection_metadata(collection_result, None)
    envelope = collection_result["envelope"]
    records = []

    for anomaly in anomalies:
        code = anomaly["code"]
        source = next((s for p, s in _PREFIXES if code.startswith(p)), None)

        # Başarısız bir kaynaktan kanıt çıkarılmaz.
        if source is None or source not in envelope["sources"]:
            continue

        raw = build_source_raw(source, envelope, collection_result)
        if not raw:
            continue

        value = anomaly.get("value")
        records.append(EvidenceDraft(
            finding_code=code,
            source_code=source,
            entity=envelope["target"],
            observed_at=metadata["collected_at"],
            collected_at=metadata["collected_at"],
            description=f"{anomaly['title']} (gözlenen değer: {value})",
            severity=anomaly["severity"],
            raw={**raw, "observed_value": value},
        ))

    return records
