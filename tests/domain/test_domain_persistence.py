
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.services.domain.domain_persistence import (
    DomainPersistenceError,
    _validate_json,
    build_domain_finding_rows,
    save_domain_evidence,
    save_domain_findings,
)


def test_validate_json_accepts_valid_data():
    data = {
        "name": "example.com",
        "score": 85,
        "active": True,
        "items": [1, 2, None],
    }

    assert _validate_json(data) is None


@pytest.mark.parametrize(
    "value",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        {1: "invalid key"},
        { "value": object() },
    ],
)
def test_validate_json_rejects_invalid_data(value):
    with pytest.raises(DomainPersistenceError):
        _validate_json(value)


def test_build_domain_finding_rows_creates_analyzer_finding():
    analysis_result = {
        "findings": [
            {
                "code": "DNS-001",
                "title": "DNS yapılandırması",
                "description": "DNS kaydı incelendi.",
                "severity": "medium",
                "score": 70,
                "evidence": {"record": "A"},
                "recommendation": "DNS kayıtlarını kontrol edin.",
            }
        ]
    }

    anomaly_result = {"anomalies": []}

    rows, analyzer_count = build_domain_finding_rows(
        "analysis-1",
        analysis_result,
        anomaly_result,
    )

    assert analyzer_count == 1
    assert len(rows) == 1
    assert rows[0]["analysis_id"] == "analysis-1"
    assert rows[0]["code"] == "DNS-001"
    assert rows[0]["is_anomaly"] is False


def test_build_domain_finding_rows_rejects_invalid_severity():
    analysis_result = {
        "findings": [
            {
                "code": "DNS-001",
                "title": "DNS yapılandırması",
                "severity": "unknown",
            }
        ]
    }

    with pytest.raises(DomainPersistenceError):
        build_domain_finding_rows(
            "analysis-1",
            analysis_result,
            {"anomalies": []},
        )


def test_save_domain_findings_returns_id_mapping(monkeypatch):
    repository = MagicMock()
    repository.add_many.return_value = [{"id": "finding-1"}]

    monkeypatch.setattr(
        "app.services.domain.domain_persistence.FindingRepository",
        lambda client: repository,
    )

    analysis_result = {
        "findings": [
            {
                "code": "DNS-001",
                "title": "DNS yapılandırması",
                "severity": "medium",
            }
        ]
    }

    result = save_domain_findings(
        MagicMock(),
        "analysis-1",
        analysis_result,
        {"anomalies": []},
    )

    assert result == {"DNS-001": "finding-1"}
    repository.add_many.assert_called_once()


def test_save_domain_findings_returns_empty_mapping_when_no_findings(
    monkeypatch,
):
    repository = MagicMock()

    monkeypatch.setattr(
        "app.services.domain.domain_persistence.FindingRepository",
        lambda client: repository,
    )

    result = save_domain_findings(
        MagicMock(),
        "analysis-1",
        {"findings": []},
        {"anomalies": []},
    )

    assert result == {}
    repository.add_many.assert_not_called()


def test_save_domain_evidence_saves_valid_evidence(monkeypatch):
    repository = MagicMock()
    repository.add_many.return_value = [{"id": "evidence-1"}]

    monkeypatch.setattr(
        "app.services.domain.domain_persistence.EvidenceRepository",
        lambda client: repository,
    )

    evidence = SimpleNamespace(
        finding_code="DNS-001",
        source_code="dns",
        entity="example.com",
        observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        collected_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
        description="DNS kaydı bulundu.",
        severity="medium",
        raw={"record": "A"},
    )

    result = save_domain_evidence(
        MagicMock(),
        "analysis-1",
        [evidence],
        {"DNS-001": "finding-1"},
        {"dns": "source-1"},
    )

    assert result == 1
    repository.add_many.assert_called_once()

    saved_rows = repository.add_many.call_args.args[0]
    assert saved_rows[0]["finding_id"] == "finding-1"
    assert saved_rows[0]["source_id"] == "source-1"
    assert saved_rows[0]["entity"] == "example.com"


def test_save_domain_evidence_returns_zero_for_empty_list(monkeypatch):
    repository = MagicMock()

    monkeypatch.setattr(
        "app.services.domain.domain_persistence.EvidenceRepository",
        lambda client: repository,
    )

    result = save_domain_evidence(
        MagicMock(),
        "analysis-1",
        [],
        {},
        {},
    )

    assert result == 0
    repository.add_many.assert_not_called()


def test_save_domain_evidence_rejects_unresolved_relationship():
    evidence = SimpleNamespace(
        finding_code="DNS-001",
        source_code="dns",
        entity="example.com",
        observed_at=None,
        collected_at=None,
        description="DNS kaydı bulundu.",
        severity="medium",
        raw={},
    )

    with pytest.raises(DomainPersistenceError):
        save_domain_evidence(
            MagicMock(),
            "analysis-1",
            [evidence],
            {},
            {},
        )


def test_save_domain_evidence_rejects_invalid_raw_data():
    evidence = SimpleNamespace(
        finding_code="DNS-001",
        source_code="dns",
        entity="example.com",
        observed_at=None,
        collected_at=None,
        description="DNS kaydı bulundu.",
        severity="medium",
        raw={"invalid": object()},
    )

    with pytest.raises(DomainPersistenceError):
        save_domain_evidence(
            MagicMock(),
            "analysis-1",
            [evidence],
            {"DNS-001": "finding-1"},
            {"dns": "source-1"},
        )


def test_save_domain_evidence_rejects_invalid_severity():
    evidence = SimpleNamespace(
        finding_code="DNS-001",
        source_code="dns",
        entity="example.com",
        observed_at=None,
        collected_at=None,
        description="DNS kaydı bulundu.",
        severity="unknown",
        raw={},
    )

    with pytest.raises(DomainPersistenceError):
        save_domain_evidence(
            MagicMock(),
            "analysis-1",
            [evidence],
            {"DNS-001": "finding-1"},
            {"dns": "source-1"},
        )
