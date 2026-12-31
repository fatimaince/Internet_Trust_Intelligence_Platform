
"""Domain okuma servisleri için birim testleri."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.services.domain import domain_read as domain_read


@pytest.fixture
def sample_analysis():
    """Örnek Domain analiz kaydı oluşturur."""

    return {
        "id": "analysis-123",
        "domain": "example.com",
        "status": "completed",
        "risk_score": 72.5,
        "risk_level": "high",
        "confidence_score": 85.0,
        "confidence_level": "high",
        "assessment_status": "completed",
        "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "started_at": datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
        "completed_at": datetime(2026, 1, 1, 0, 5, tzinfo=timezone.utc),
        "error_message": None,
        "data_quality": {
            "summary": "Veri kalitesi yeterli.",
            "score_breakdown": {
                "dns": 80,
                "tls": 90,
            },
        },
    }


def test_utc_converts_naive_datetime_to_utc():
    """Saat dilimi olmayan tarih UTC kabul edilmelidir."""

    value = datetime(2026, 1, 1, 12, 0)

    result = domain_read._utc(value)

    assert result is not None
    assert result.tzinfo == timezone.utc
    assert result.hour == 12


def test_utc_returns_none_for_none():
    """Boş tarih değeri None dönmelidir."""

    assert domain_read._utc(None) is None


def test_iso_returns_utc_iso_string():
    """Tarih UTC ISO 8601 biçiminde dönmelidir."""

    value = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)

    result = domain_read._iso(value)

    assert result == "2026-01-01T12:00:00+00:00"


def test_analysis_summary_returns_expected_fields(sample_analysis):
    """Analiz özeti beklenen alanları içermelidir."""

    result = domain_read.analysis_summary(sample_analysis)

    assert result["id"] == "analysis-123"
    assert result["domain"] == "example.com"
    assert result["status"] == "completed"
    assert result["risk_score"] == 72.5
    assert result["risk_level"] == "high"
    assert result["confidence_score"] == 85.0
    assert result["data_quality"]["summary"] == "Veri kalitesi yeterli."


def test_analysis_summary_handles_invalid_data_quality(sample_analysis):
    """Geçersiz data_quality boş sözlük olarak ele alınmalıdır."""

    sample_analysis["data_quality"] = None

    result = domain_read.analysis_summary(sample_analysis)

    assert result["data_quality"] == {}


def test_get_analysis_view_includes_breakdown(sample_analysis):
    """İstenirse skor kırılımı sonuçta bulunmalıdır."""

    result = domain_read.get_analysis_view(
        sample_analysis,
        include={"breakdown"},
    )

    assert result["score_breakdown"] == {
        "dns": 80,
        "tls": 90,
    }


def test_get_analysis_view_rejects_unknown_include(sample_analysis):
    """Desteklenmeyen alan isteği reddedilmelidir."""

    with pytest.raises(ValueError):
        domain_read.get_analysis_view(
            sample_analysis,
            include={"unknown"},
        )


def test_list_analyses_returns_summaries():
    """Analiz listesi özet biçiminde dönmelidir."""

    repository = MagicMock()
    repository.list_recent.return_value = [
        {
            "id": "analysis-123",
            "domain": "example.com",
            "status": "completed",
        },
        "invalid-row",
    ]

    result = domain_read.list_analyses(repository, limit=10)

    assert len(result) == 1
    assert result[0]["id"] == "analysis-123"

    repository.list_recent.assert_called_once_with(
        limit=10,
        domain=None,
        module="domain",
    )


@pytest.mark.parametrize("limit", [0, 101, -1, True, "20"])
def test_list_analyses_rejects_invalid_limit(limit):
    """Geçersiz liste limitleri reddedilmelidir."""

    repository = MagicMock()

    with pytest.raises(ValueError):
        domain_read.list_analyses(repository, limit=limit)


def test_list_analyses_rejects_empty_domain():
    """Boş domain filtresi reddedilmelidir."""

    repository = MagicMock()

    with pytest.raises(ValueError):
        domain_read.list_analyses(
            repository,
            domain=" ",
        )


def test_get_findings_applies_filters():
    """Bulgu filtreleri doğru uygulanmalıdır."""

    client = MagicMock()

    rows = [
        {
            "id": "finding-1",
            "code": "DNS_ANOMALY",
            "title": "DNS anomalisi",
            "category": "anomaly",
            "severity": "high",
            "is_anomaly": True,
            "rationale": "Beklenmeyen DNS kaydı.",
            "entity": "example.com",
            "details": {"record": "A"},
            "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
        },
        {
            "id": "finding-2",
            "code": "TLS_INFO",
            "title": "TLS bilgisi",
            "category": "characteristic",
            "severity": "info",
            "is_anomaly": False,
            "rationale": "TLS bilgisi bulundu.",
            "entity": "example.com",
            "details": {},
            "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
        },
    ]

    with patch.object(
        domain_read.FindingRepository,
        "list_for_analysis",
        return_value=rows,
    ):
        result = domain_read.get_findings(
            client,
            "analysis-123",
            severity="high",
            category="anomaly",
            anomalies_only=True,
        )

    assert len(result) == 1
    assert result[0]["code"] == "DNS_ANOMALY"
    assert result[0]["is_anomaly"] is True


@pytest.mark.parametrize(
    ("severity", "category"),
    [
        ("urgent", None),
        (None, "unknown"),
    ],
)
def test_get_findings_rejects_invalid_filters(severity, category):
    """Geçersiz bulgu filtreleri reddedilmelidir."""

    with pytest.raises(ValueError):
        domain_read.get_findings(
            MagicMock(),
            "analysis-123",
            severity=severity,
            category=category,
        )


def test_get_findings_normalizes_invalid_details():
    """Sözlük olmayan details alanı boş sözlüğe dönüştürülmelidir."""

    row = {
        "id": "finding-1",
        "code": "TEST",
        "title": "Test bulgusu",
        "category": "indicator",
        "severity": "low",
        "is_anomaly": False,
        "rationale": "Test açıklaması",
        "entity": "example.com",
        "details": None,
        "created_at": None,
    }

    with patch.object(
        domain_read.FindingRepository,
        "list_for_analysis",
        return_value=[row],
    ):
        result = domain_read.get_findings(
            MagicMock(),
            "analysis-123",
        )

    assert result[0]["details"] == {}


def test_get_evidence_returns_items_and_source_summary():
    """Kanıtlar kaynak bilgileriyle birlikte dönmelidir."""

    client = MagicMock()

    evidence_rows = [
        {
            "id": "evidence-1",
            "finding_id": "finding-1",
            "source_id": "source-1",
            "entity": "example.com",
            "observed_at": datetime(
                2026, 1, 1, tzinfo=timezone.utc
            ),
            "collected_at": datetime(
                2026, 1, 2, tzinfo=timezone.utc
            ),
            "description": "DNS kaydı bulundu.",
            "severity": "medium",
            "raw": {"record": "A"},
        }
    ]

    finding_rows = [
        {
            "id": "finding-1",
            "code": "DNS_RECORD",
        }
    ]

    with (
        patch.object(
            domain_read.EvidenceRepository,
            "list_for_analysis",
            return_value=evidence_rows,
        ),
        patch.object(
            domain_read.FindingRepository,
            "list_for_analysis",
            return_value=finding_rows,
        ),
    ):
        result = domain_read.get_evidence(
            client,
            "analysis-123",
            {"source-1": "DNS"},
        )

    assert len(result["items"]) == 1
    assert result["items"][0]["finding_code"] == "DNS_RECORD"
    assert result["items"][0]["source_name"] == "DNS"
    assert result["items"][0]["raw"] == {"record": "A"}

    assert len(result["source_summary"]) == 1
    assert result["source_summary"][0]["evidence_count"] == 1


def test_get_evidence_normalizes_invalid_raw():
    """Sözlük olmayan raw alanı boş sözlüğe dönüştürülmelidir."""

    evidence_rows = [
        {
            "id": "evidence-1",
            "finding_id": None,
            "source_id": "source-1",
            "entity": "example.com",
            "observed_at": None,
            "collected_at": None,
            "description": "Kanıt açıklaması",
            "severity": "info",
            "raw": None,
        }
    ]

    with (
        patch.object(
            domain_read.EvidenceRepository,
            "list_for_analysis",
            return_value=evidence_rows,
        ),
        patch.object(
            domain_read.FindingRepository,
            "list_for_analysis",
            return_value=[],
        ),
    ):
        result = domain_read.get_evidence(
            MagicMock(),
            "analysis-123",
            {},
        )

    assert result["items"][0]["raw"] == {}
    assert result["source_summary"][0]["source_name"] == "source-1"


def test_get_module_result_returns_expected_result(sample_analysis):
    """Tamamlanmış analiz ortak modül sonucu biçiminde dönmelidir."""

    result = domain_read.get_module_result(
        sample_analysis,
        findings=[],
    )

    assert result["module"] == "domain"
    assert result["entity"] == "example.com"
    assert result["risk_score"] == 72.5
    assert result["confidence_score"] == 85.0
    assert result["findings"] == []
    assert result["analyzed_at"] is not None


@pytest.mark.parametrize("status", ["pending", "running"])
def test_get_module_result_rejects_in_progress_analysis(
    sample_analysis,
    status,
):
    """Devam eden analiz için modül sonucu üretilmemelidir."""

    sample_analysis["status"] = status

    with pytest.raises(ValueError):
        domain_read.get_module_result(
            sample_analysis,
            findings=[],
        )
