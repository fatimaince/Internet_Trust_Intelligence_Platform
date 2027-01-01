from datetime import datetime, timezone

from modules.infrastructure.envelope_adapter import build_envelopes
from modules.infrastructure.models import CleanedCollection, CollectionIssue


def _collection(*, dns_status="resolved", issues=None):
    return CleanedCollection(
        domain="example.com",
        collected_at=datetime.now(timezone.utc),
        dns_status=dns_status,
        issues=list(issues or []),
    )


def test_normal_multi_origin_warning_does_not_make_common_collection_partial():
    warning = CollectionIssue(
        stage="collection",
        entity="203.0.113.10",
        error_type="asn_warning",
        message="Birden fazla origin ASN (multihoming olabilir).",
    )

    envelopes = build_envelopes(_collection(issues=[warning]), "11111111-1111-4111-8111-111111111111")

    assert len(envelopes) == 1
    assert envelopes[0]["collection_status"] == "success"


def test_real_collection_error_keeps_common_collection_partial():
    issue = CollectionIssue(
        stage="collection",
        entity="203.0.113.10",
        error_type="asn_lookup_error",
        message="ASN sorgusu zaman aşımına uğradı.",
    )

    envelopes = build_envelopes(_collection(issues=[issue]), "11111111-1111-4111-8111-111111111111")

    assert envelopes[0]["collection_status"] == "partial"


def test_dns_error_keeps_common_collection_failed():
    envelopes = build_envelopes(
        _collection(dns_status="error"),
        "11111111-1111-4111-8111-111111111111",
    )

    assert envelopes[0]["collection_status"] == "failed"
