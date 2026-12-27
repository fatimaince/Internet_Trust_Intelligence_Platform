
"""Domain Collector ve Evidence Builder entegrasyon testleri."""

from datetime import datetime, timezone
from uuid import uuid4

from modules.domain.collector import DomainCollector
from modules.domain.providers.base import ProviderResult
from modules.domain.analyzers.findings import Finding
from modules.domain.evidence.builder import build_evidence


ANALYZED_AT = datetime(
    2026, 12, 20, 10, 5, tzinfo=timezone.utc
)


class FakeProvider:
    """Gerçek API çağrısı yapmadan ProviderResult döndürür."""

    def __init__(self, result):
        self.result = result

    def collect(self, domain):
        return self.result


def make_collector(
    *,
    rdap_success=True,
    dns_success=True,
    tls_success=True,
    ct_success=False,
):
    """Sahte sağlayıcılarla DomainCollector oluşturur."""

    rdap_result = ProviderResult(
        source="rdap",
        success=rdap_success,
        data={
            "registration_date": "2026-01-01T00:00:00Z",
            "expiration_date": "2027-01-01T00:00:00Z",
            "registrar": "Example Registrar",
            "domain_age_days": 353,
        } if rdap_success else {},
        error=None if rdap_success else "RDAP test hatası",
    )

    dns_result = ProviderResult(
        source="dns",
        success=dns_success,
        data={
            "A": ["192.0.2.1"],
            "AAAA": [],
            "NS": ["ns1.example.com"],
            "MX": ["10 mail.example.com"],
            "TXT": ["v=spf1 -all"],
        } if dns_success else {},
        error=None if dns_success else "DNS test hatası",
    )

    tls_result = ProviderResult(
        source="tls",
        success=tls_success,
        data={
            "issuer": "Example CA",
            "valid_from": "2026-01-01T00:00:00Z",
            "valid_to": "2027-01-01T00:00:00Z",
        } if tls_success else {},
        error=None if tls_success else "TLS test hatası",
    )

    ct_result = ProviderResult(
        source="certificate_transparency",
        success=ct_success,
        data={
            "certificates": [
                {
                    "id": "12345",
                    "common_name": "example.com",
                    "name_value": "example.com",
                    "issuer": "Example CA",
                    "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2027-01-01T00:00:00Z",
                }
            ]
        } if ct_success else {},
        error=None if ct_success else "CT test hatası",
    )

    return DomainCollector(
        rdap_provider=FakeProvider(rdap_result),
        dns_provider=FakeProvider(dns_result),
        tls_provider=FakeProvider(tls_result),
        ct_provider=FakeProvider(ct_result),
    )


def make_finding():
    """Gerçek Finding modelinden test bulgusu oluşturur."""

    return Finding(
        code="DOMAIN_RECENTLY_REGISTERED",
        title="Yeni kaydedilmiş domain",
        description="Domain yakın zamanda kaydedilmiş.",
        severity="high",
        score=20,
        evidence={"domain_age_days": 5},
        recommendation="Domain geçmişini inceleyin.",
    )


class TestDomainEvidenceIntegration:
    """Collector ve Evidence Builder birlikte test edilir."""

    def test_collector_output_can_be_used_by_evidence_builder(self):
        collector = make_collector()

        collection_result = collector.collect(
            target="example.com",
            assessment_id=str(uuid4()),
        )

        evidence = build_evidence(
            collection_result=collection_result,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert isinstance(evidence, list)
        assert all(item.entity == "example.com" for item in evidence)

    def test_successful_rdap_source_is_preserved_in_envelope(self):
        collector = make_collector()

        result = collector.collect(
            target="example.com",
            assessment_id=str(uuid4()),
        )

        envelope = result["envelope"]

        assert envelope["module"] == "domain"
        assert "rdap" in envelope["sources"]
        assert envelope["collection_status"] == "partial"

    def test_rdap_data_reaches_evidence_builder(self):
        collector = make_collector()

        collection_result = collector.collect(
            target="example.com",
            assessment_id=str(uuid4()),
        )

        evidence = build_evidence(
            collection_result=collection_result,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        rdap_evidence = [
            item for item in evidence
            if item.source_code == "rdap"
        ]

        assert rdap_evidence
        assert any(
            item.raw.get("domain_age_days") == 353
            for item in rdap_evidence
        )

    def test_failed_rdap_source_does_not_produce_rdap_evidence(self):
        collector = make_collector(rdap_success=False)

        collection_result = collector.collect(
            target="example.com",
            assessment_id=str(uuid4()),
        )

        evidence = build_evidence(
            collection_result=collection_result,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert all(
            item.source_code != "rdap"
            for item in evidence
        )

    def test_all_failed_providers_produce_no_evidence(self):
        collector = make_collector(
            rdap_success=False,
            dns_success=False,
            tls_success=False,
            ct_success=False,
        )

        collection_result = collector.collect(
            target="example.com",
            assessment_id=str(uuid4()),
        )

        assert collection_result["envelope"]["collection_status"] == "failed"

        evidence = build_evidence(
            collection_result=collection_result,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert evidence == []

    def test_collector_raw_data_is_not_modified_by_evidence_builder(self):
        collector = make_collector()

        collection_result = collector.collect(
            target="example.com",
            assessment_id=str(uuid4()),
        )

        original_raw_data = {
            section: values.copy()
            for section, values in collection_result["envelope"]["raw_data"].items()
        }

        build_evidence(
            collection_result=collection_result,
            findings=[make_finding()],
            analyzed_at=ANALYZED_AT,
        )

        assert collection_result["envelope"]["raw_data"] == original_raw_data

    def test_invalid_assessment_id_is_rejected_by_collector(self):
        collector = make_collector()

        try:
            collector.collect(
                target="example.com",
                assessment_id="invalid-uuid",
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Geçersiz assessment_id reddedilmeliydi.")
