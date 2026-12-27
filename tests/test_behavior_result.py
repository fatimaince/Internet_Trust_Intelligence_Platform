from app.services.behavior_result import to_behavior_module_result
from common.envelope import CollectionEnvelope, empty_raw_data, new_uuid
from modules.behavior.analysis import analyze_behavior_collection


def _analysis():
    raw = empty_raw_data("behavior")
    raw.update(
        {
            "status_code": 200,
            "response_time_seconds": 0.25,
            "https_enabled": True,
            "content_type": "text/html; charset=utf-8",
            "page_title": "Example",
            "security_headers": {
                "hsts": "max-age=31536000",
                "csp": "default-src 'self'",
            },
        }
    )
    envelope = CollectionEnvelope(
        assessment_id=new_uuid(),
        module="behavior",
        target="https://example.test/",
        sources=[],
        collection_status="success",
        raw_data=raw,
    )
    return analyze_behavior_collection(envelope)


def test_behavior_module_result_preserves_finding_context_without_scores():
    analysis = _analysis()

    result = to_behavior_module_result(
        analysis,
        evidence_source="behavior_test_source",
    )

    assert result.module == "behavior"
    assert result.entity == analysis.target
    assert result.risk_score is None
    assert result.confidence_score is None
    assert result.analyzed_at == analysis.analyzed_at
    assert result.findings

    source_finding = next(item for item in result.findings if item.evidence)
    evidence = source_finding.evidence[0]
    assert evidence.source == "behavior_test_source"
    assert evidence.entity == analysis.target
    assert evidence.observed_at == analysis.observed_at
    assert evidence.raw["rules_version"] == analysis.rules_version
    assert "category" in evidence.raw
    assert "affected" in evidence.raw
    assert "basis" in evidence.raw
    assert "details" in evidence.raw


def test_behavior_module_result_requires_explicit_evidence_source():
    analysis = _analysis()

    try:
        to_behavior_module_result(analysis, evidence_source="")
    except ValueError as exc:
        assert "evidence_source" in str(exc)
    else:
        raise AssertionError("Boş evidence source kabul edilmemeliydi")
