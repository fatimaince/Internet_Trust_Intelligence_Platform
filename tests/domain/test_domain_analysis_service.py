
"""Domain analiz servisinin birim testleri."""

from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.services.domain import domain_analysis as service


class FakeAnalysisRepository:
    """Veritabanı repository davranışını taklit eder."""

    def __init__(self, client):
        self.client = client

    def list_active(self, domain=None, module=None, since=None):
        if domain is not None:
            return self.client.domain_active_analyses
        return self.client.all_active_analyses

    def create(self, domain, module=None):
        self.client.created_domain = domain
        self.client.created_module = module
        return {"id": self.client.created_id}

    def get(self, analysis_id):
        return self.client.analysis

    def mark_running(self, analysis_id):
        self.client.mark_running_called = True
        return self.client.mark_running_result

    def update(self, analysis_id, **kwargs):
        self.client.updated_data = kwargs
        return self.client.update_result

    def mark_failed(self, analysis_id, error):
        self.client.failed_error = error
        return self.client.mark_failed_result


@pytest.fixture
def repository_client(monkeypatch):
    client = MagicMock()

    client.domain_active_analyses = []
    client.all_active_analyses = []
    client.created_id = str(uuid4())

    client.analysis = {
        "id": client.created_id,
        "domain": "example.com",
        "status": "pending",
    }

    client.mark_running_result = True
    client.mark_running_called = False
    client.update_result = True
    client.failed_error = None
    client.mark_failed_result = True

    monkeypatch.setattr(
        service,
        "AnalysisRepository",
        FakeAnalysisRepository,
    )

    return client


# ---------------------------------------------------------
# request_analysis testleri
# ---------------------------------------------------------

def test_request_analysis_creates_new_analysis(repository_client):
    result = service.request_analysis(
        repository_client,
        "https://example.com",
    )

    assert result.analysis_id == repository_client.created_id
    assert result.domain == "example.com"
    assert result.reused is False
    assert repository_client.created_domain == "example.com"


def test_request_analysis_reuses_active_analysis(repository_client):
    existing_id = str(uuid4())

    repository_client.domain_active_analyses = [
        {"id": existing_id}
    ]

    result = service.request_analysis(
        repository_client,
        "example.com",
    )

    assert result.analysis_id == existing_id
    assert result.reused is True
    assert result.domain == "example.com"


def test_request_analysis_raises_capacity_exceeded(repository_client):
    repository_client.all_active_analyses = [
        {"id": str(uuid4())},
        {"id": str(uuid4())},
    ]

    with pytest.raises(service.CapacityExceeded):
        service.request_analysis(
            repository_client,
            "example.com",
            max_active=2,
        )


@pytest.mark.parametrize(
    "max_active",
    [0, -1, True, 1.5, "10"],
)
def test_request_analysis_rejects_invalid_max_active(
    repository_client,
    max_active,
):
    with pytest.raises(ValueError):
        service.request_analysis(
            repository_client,
            "example.com",
            max_active=max_active,
        )


@pytest.mark.parametrize(
    "reuse_minutes",
    [-1, True, 1.5, "15"],
)
def test_request_analysis_rejects_invalid_reuse_minutes(
    repository_client,
    reuse_minutes,
):
    with pytest.raises(ValueError):
        service.request_analysis(
            repository_client,
            "example.com",
            reuse_minutes=reuse_minutes,
        )


# ---------------------------------------------------------
# Confidence score testleri
# ---------------------------------------------------------

def test_confidence_score_returns_percentage():
    result = service._confidence_score(
        {"source_coverage": {"score": 0.85}}
    )

    assert result == 85.0


@pytest.mark.parametrize(
    "coverage",
    [
        None,
        {},
        {"score": True},
        {"score": -0.1},
        {"score": 1.1},
        {"score": "0.5"},
    ],
)
def test_confidence_score_rejects_invalid_coverage(coverage):
    result = service._confidence_score(
        {"source_coverage": coverage}
    )

    assert result is None


# ---------------------------------------------------------
# Risk değerleri testleri
# ---------------------------------------------------------

def test_risk_values_returns_not_assessed_when_score_missing():
    result = service._risk_values({}, "success")

    assert result == (None, None, "not_assessable")


def test_risk_values_returns_valid_values():
    result = service._risk_values(
        {
            "risk_score": 75,
            "risk_level": "high",
            "risk_assessment_status": "assessed",
        },
        "success",
    )

    assert result == (75, "high", "assessed")


def test_risk_values_changes_assessed_to_partial():
    result = service._risk_values(
        {
            "risk_score": 75,
            "risk_level": "high",
            "risk_assessment_status": "assessed",
        },
        "partial",
    )

    assert result == (75, "high", "partial")


@pytest.mark.parametrize(
    "score",
    [-1, 101, True, "75"],
)
def test_risk_values_rejects_invalid_score(score):
    with pytest.raises(ValueError):
        service._risk_values(
            {
                "risk_score": score,
                "risk_level": "high",
                "risk_assessment_status": "assessed",
            },
            "success",
        )


# ---------------------------------------------------------
# Collector doğrulama testleri
# ---------------------------------------------------------

def test_validate_collection_accepts_valid_result():
    analysis_id = str(uuid4())

    result = {
        "envelope": {
            "assessment_id": analysis_id,
            "module": "domain",
            "target": "example.com",
            "collection_status": "success",
            "raw_data": {},
            "sources": [],
        }
    }

    validated = service._validate_collection(
        result,
        analysis_id,
        "example.com",
    )

    assert validated == result


def test_validate_collection_rejects_wrong_analysis_id():
    result = {
        "envelope": {
            "assessment_id": str(uuid4()),
            "module": "domain",
            "target": "example.com",
            "collection_status": "success",
            "raw_data": {},
            "sources": [],
        }
    }

    with pytest.raises(ValueError):
        service._validate_collection(
            result,
            str(uuid4()),
            "example.com",
        )


def test_validate_collection_rejects_invalid_module():
    analysis_id = str(uuid4())

    result = {
        "envelope": {
            "assessment_id": analysis_id,
            "module": "other",
            "target": "example.com",
            "collection_status": "success",
            "raw_data": {},
            "sources": [],
        }
    }

    with pytest.raises(ValueError):
        service._validate_collection(
            result,
            analysis_id,
            "example.com",
        )


# ---------------------------------------------------------
# run_analysis testleri
# ---------------------------------------------------------

def test_run_analysis_completes_successfully(
    repository_client,
    monkeypatch,
):
    analysis_id = repository_client.created_id

    collector = MagicMock()
    collector.collect.return_value = {
        "envelope": {
            "assessment_id": analysis_id,
            "module": "domain",
            "target": "example.com",
            "collection_status": "success",
            "raw_data": {},
            "sources": [],
        },
        "warnings": {},
    }

    monkeypatch.setattr(
        service,
        "clean_domain_raw_data",
        lambda data: data,
    )

    monkeypatch.setattr(
        service,
        "engineer_domain_features",
        lambda **kwargs: {"features": {}},
    )

    monkeypatch.setattr(
        service,
        "analyze_domain_features",
        lambda result: {
            "findings": [],
            "risk_score": 75,
            "risk_level": "high",
            "risk_assessment_status": "assessed",
            "source_coverage": {"score": 0.9},
            "analysis_confidence": "high",
        },
    )

    monkeypatch.setattr(
        service,
        "detect_domain_anomalies",
        lambda result: {},
    )

    monkeypatch.setattr(
        service,
        "build_evidence",
        lambda **kwargs: [],
    )

    monkeypatch.setattr(
        service,
        "ensure_domain_sources",
        lambda client: {},
    )

    monkeypatch.setattr(
        service,
        "save_domain_findings",
        lambda **kwargs: {},
    )

    monkeypatch.setattr(
        service,
        "save_domain_evidence",
        lambda **kwargs: 0,
    )

    service.run_analysis(
        repository_client,
        collector,
        analysis_id,
    )

    assert repository_client.mark_running_called is True
    assert repository_client.updated_data["status"] == "completed"
    assert repository_client.failed_error is None
    collector.collect.assert_called_once()


def test_run_analysis_ignores_non_pending_analysis(
    repository_client,
):
    repository_client.analysis["status"] = "completed"

    collector = MagicMock()

    service.run_analysis(
        repository_client,
        collector,
        repository_client.created_id,
    )

    assert repository_client.mark_running_called is False
    collector.collect.assert_not_called()


def test_run_analysis_marks_failed_when_collection_fails(
    repository_client,
):
    collector = MagicMock()
    collector.collect.side_effect = RuntimeError("Collection failed")

    service.run_analysis(
        repository_client,
        collector,
        repository_client.created_id,
    )

    assert repository_client.failed_error is not None
    assert "RuntimeError" in repository_client.failed_error


def test_run_analysis_rejects_invalid_uuid(repository_client):
    collector = MagicMock()

    with pytest.raises(ValueError):
        service.run_analysis(
            repository_client,
            collector,
            "invalid-uuid",
        )

    collector.collect.assert_not_called()


def test_run_analysis_rejects_missing_analysis(repository_client):
    repository_client.analysis = None

    service.run_analysis(
        repository_client,
        MagicMock(),
        repository_client.created_id,
    )

    assert repository_client.failed_error is not None
    assert "AnalysisStateError" in repository_client.failed_error
