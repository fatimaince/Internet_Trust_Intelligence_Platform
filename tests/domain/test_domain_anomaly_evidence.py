from uuid import uuid4

from app.services.domain.domain_anomaly_evidence import build_anomaly_evidence


def collection(sources):
    return {
        "envelope": {
            "module": "domain", "target": "example.com", "assessment_id": str(uuid4()),
            "sources": sources, "collection_status": "partial",
            "collected_at": "2027-01-01T00:00:00+00:00", "raw_data": {},
        },
        "certificate_transparency": {"certificates": [{"id": "1", "common_name": "example.com"}]},
    }


ANOMALIES = [
    {"code": "CT_CERTIFICATE_VOLUME_HIGH", "title": "High certificate volume",
     "severity": "medium", "value": 500},
    {"code": "DOMAIN_HIGH_ENTROPY", "title": "High entropy", "severity": "low", "value": 4},
]


def test_source_backed_anomaly_gets_evidence():
    records = build_anomaly_evidence(collection(["certificate_transparency"]), ANOMALIES)
    assert [r.finding_code for r in records] == ["CT_CERTIFICATE_VOLUME_HIGH"]
    assert records[0].raw["observed_value"] == 500


def test_failed_source_gets_no_evidence():
    assert build_anomaly_evidence(collection(["dns"]), ANOMALIES) == []
