"""Paket 2: uygulama, gerçek Reputation pipeline ve çevrimdışı güvenlik sınırları."""

import base64
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from importlib import import_module
from threading import Barrier
from unittest.mock import Mock
from urllib.parse import quote, urlsplit
from uuid import UUID

import pytest
import requests
from pydantic import ValidationError

from tests.test_reputation_api import (
    ASSESSMENT, DETAIL, KEY, PATH, PRIVATE, TARGET, WRONG,
    assert_error, assert_private, isolated as isolated, replace_call, request, response_data,
)


def provider(name, verdict="harmless", *, configured=True, supported=True, phishing=None):
    from modules.reputation.providers import BaseProvider, ProviderError, ProviderResult

    stub = Mock(spec=BaseProvider)
    stub.name = name
    stub.configured = configured
    stub.supports.return_value = supported
    if verdict == "error":
        stub.lookup.side_effect = ProviderError(f"{DETAIL} {PRIVATE}")
    else:
        stub.lookup.return_value = ProviderResult(
            name, verdict, phishing_indicators=[phishing] if phishing else [],
        )
    return stub


def sources(isolated, *providers):
    isolated.factory.side_effect = None
    isolated.factory.return_value = list(providers)


def application():
    # Yalnızca isolated fixture'ı kurulduktan sonra içe aktarılır.
    return import_module("app.main").app


def analyze(target=TARGET, *, assessment=None):
    body = {"target": target}
    if assessment is not None:
        body["assessment_id"] = str(assessment)
    response = request(application(), body=body)
    assert response.status_code == 200
    return response.json()


def utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    assert parsed.utcoffset() == timedelta(0)
    return parsed


def test_main_import_and_health_are_offline(isolated):
    root = logging.getLogger()
    before = root.level, list(root.handlers)
    response = request(application(), method="GET", path="/health", key=None)
    assert response.status_code == 200
    assert response.json()["env"] == isolated.settings.app_env
    assert (root.level, root.handlers) == before
    isolated.factory.assert_not_called()


def test_exported_application_registers_reputation():
    assert "post" in application().openapi()["paths"].get(PATH, {})


def test_factory_creates_application_with_reputation_and_existing_routes():
    app = import_module("app.main").create_app()
    paths = app.openapi()["paths"]
    assert "/health" in paths and "/health/db" in paths
    assert "post" in paths["/api/behavior/analyze"]
    assert "post" in paths["/api/infrastructure/analyze"]
    assert "post" in paths["/api/domain/analyze"]
    assert "post" in paths.get(PATH, {})


@pytest.mark.parametrize(("configured", "key", "status", "code"), [
    (KEY, WRONG, 401, "invalid_api_key"),
    (None, KEY, 503, "authentication_not_configured"),
])
def test_application_auth_precedes_collection(isolated, configured, key, status, code, caplog):
    isolated.settings.api_key = configured
    with caplog.at_level(logging.DEBUG):
        response = request(application(), key=key)
    assert_error(response, status, code)
    isolated.factory.assert_not_called()
    assert_private(caplog, response, TARGET)


@pytest.mark.parametrize(("target", "verdict"), [
    ("example.test", "harmless"), ("8.8.8.8", "unknown"),
    ("2606:4700:4700::1111", "harmless"), (TARGET + "#" + PRIVATE, "malicious"),
], ids=["domain", "unknown-ip", "ipv6", "malicious-url"])
def test_real_analysis_through_http(isolated, target, verdict, caplog):
    fake = provider("virustotal", verdict)
    sources(isolated, fake)
    with caplog.at_level(logging.DEBUG):
        payload = analyze(target)
    fake.lookup.assert_called_once()
    clean = target.partition("#")[0]
    assert fake.lookup.call_args.args[0].original == clean
    assert payload["collection_status"] == "success" and payload["error_code"] is None
    result = payload["module_result"]
    assert result["module"] == "reputation" and result["entity"] == clean
    if verdict == "harmless":
        assert result["risk_score"] == 0 and result["confidence_score"] > 0
    elif verdict == "unknown":
        assert result["risk_score"] is None
    else:
        assert result["risk_score"] > 0
        assert any(f["evidence"] for f in result["findings"])
    assert PRIVATE not in str(payload)
    assert_private(caplog, None, clean)


def test_correlated_evidence_does_not_double_count_risk(isolated):
    url = "https://example.test/Pay"
    sources(isolated, provider("virustotal", "malicious"), provider("urlhaus"),
            provider("openphish", "malicious", phishing=url))
    result = analyze(url)["module_result"]
    rows = {}
    for finding in result["findings"]:
        for evidence in finding["evidence"]:
            row = (evidence.get("raw") or {}).get("risk_contribution")
            if row:
                assert row["code"] == finding["code"]
                rows[row["code"]] = row
    assert {"REP_MULTIPLE_MALICIOUS", "REP_PHISHING_DETECTED"} <= rows.keys()
    assert sum(row["included"] for row in rows.values()) == 1
    assert result["risk_score"] == pytest.approx(sum(r["points"] for r in rows.values() if r["included"]))


@pytest.mark.parametrize(("scenario", "expected"), [
    ("mixed", "partial"), ("missing-and-good", "partial"), ("all-errors", "failed"),
    ("unconfigured", "failed"), ("unsupported", "failed"), ("empty", "failed"),
])
def test_collection_failure_is_data_quality_not_http_error(isolated, scenario, expected, caplog):
    good = provider("virustotal")
    broken = provider("urlhaus", "error")
    missing = provider("alienvault_otx", configured=False)
    unsupported = provider("abuseipdb", supported=False)
    chosen = {
        "mixed": [good, broken], "missing-and-good": [missing, good],
        "all-errors": [broken], "unconfigured": [missing],
        "unsupported": [unsupported], "empty": [],
    }[scenario]
    sources(isolated, *chosen)
    with caplog.at_level(logging.DEBUG):
        response = request(application())
    assert response.status_code == 200
    payload = response.json()
    assert payload["collection_status"] == expected
    assert payload["error_code"] == f"collection_{expected}"
    result = payload["module_result"]
    if expected == "failed":
        assert result["risk_score"] is None and result["confidence_score"] == 0
    else:
        assert result["risk_score"] == 0 and result["confidence_score"] > 0
    missing.lookup.assert_not_called()
    unsupported.lookup.assert_not_called()
    assert_private(caplog, response)
    assert_private(caplog, None, TARGET)


def test_same_assessment_produces_distinct_collection_ids(isolated):
    sources(isolated, provider("openphish"))
    first, second = analyze(assessment=ASSESSMENT), analyze(assessment=ASSESSMENT)
    assert first["assessment_id"] == second["assessment_id"] == str(ASSESSMENT)
    assert len({ASSESSMENT, UUID(first["collection_id"]), UUID(second["collection_id"])}) == 3


def test_missing_assessment_generates_independent_ids(isolated):
    sources(isolated, provider("openphish"))
    identifiers = {UUID(payload[field]) for payload in (analyze(), analyze())
                   for field in ("assessment_id", "collection_id")}
    assert len(identifiers) == 4


@pytest.mark.parametrize("status", ["success", "partial", "failed"])
def test_analysis_and_evidence_keep_collection_identity_and_utc(isolated, monkeypatch, status):
    from modules.reputation import collector

    original = collector.collect_with_evidence
    records = []

    def observe(*args, **kwargs):
        record, evidence = original(*args, **kwargs)
        records.append(record)
        return record, evidence

    replace_call(monkeypatch, collector, "collect_with_evidence", observe, isolated.service)
    good = provider("virustotal", "malicious")
    bad = provider("urlhaus", "error")
    sources(isolated, *{"success": [good], "partial": [good, bad], "failed": [bad]}[status])
    data = analyze(assessment=ASSESSMENT)
    record, = records
    for key in ("assessment_id", "collection_id", "collection_status"):
        assert record[key] == data[key]
    assert data["collection_status"] == status
    observed = utc(data["collected_at"])
    assert observed == utc(record["collected_at"])
    utc(data["module_result"]["analyzed_at"])
    items = [e for f in data["module_result"]["findings"] for e in f["evidence"]]
    assert items and all(utc(item["observed_at"]) == observed for item in items)


@pytest.mark.parametrize("scenario", ["one", "multiple", "partial", "failed"])
def test_pipeline_runs_once_and_transfers_original_scores(isolated, monkeypatch, scenario):
    from modules.reputation import collector, integration
    from modules.reputation.analyzers import engine as analyzer
    from modules.reputation.scoring import context, engine

    good, other = provider("virustotal"), provider("openphish")
    bad = provider("urlhaus", "error")
    chosen = {"one": [good], "multiple": [good, other], "partial": [good, bad], "failed": [bad]}[scenario]
    sources(isolated, *chosen)
    spies = []
    scores = []
    original_score = engine.score_reputation

    def capture_scores(*args, **kwargs):
        scores.append(original_score(*args, **kwargs))
        return scores[-1]

    for owner, name in (
        (isolated.service, "run_reputation_analysis"), (collector, "collect_with_evidence"),
        (analyzer, "analyze_reputation"), (context, "build_scoring_context"),
        (engine, "score_reputation"), (integration, "to_reputation_module_result"),
    ):
        wrapped = capture_scores if name == "score_reputation" else getattr(owner, name)
        spy = Mock(wraps=wrapped)
        replace_call(monkeypatch, owner, name, spy, isolated.service)
        spies.append(spy)
    payload = analyze()
    for spy in spies:
        spy.assert_called_once()
    for item in chosen:
        item.lookup.assert_called_once()
    score, = scores
    assert payload["score_model_version"] == score.scoring_version
    assert payload["module_result"]["risk_score"] == score.risk.score
    assert payload["module_result"]["confidence_score"] == score.confidence.score


@pytest.mark.parametrize("target", [
    "127.0.0.1", "https://[::1]/", "printer.local",
    f"https://{PRIVATE}@example.test/", f"https://example.test/?%74oken={PRIVATE}",
], ids=["loopback", "ipv6", "local", "userinfo", "encoded-sensitive-query"])
def test_target_policy_runs_before_provider_factory(isolated, caplog, target):
    with caplog.at_level(logging.DEBUG):
        response = request(application(), body={"target": target})
    assert_error(response, 422, "invalid_target")
    isolated.factory.assert_not_called()
    assert_private(caplog, response, target)


def test_public_response_without_persistence(isolated):
    sources(isolated, provider("virustotal", "malicious"))
    data = analyze()
    assert set(data) == set(response_data())
    assert data["persistence_status"] == "not_attempted"
    assert not {"analysis_id", "raw_data", "error", "scores"} & data["module_result"].keys()


HTTP_LOG = logging.getLogger("urllib3.connectionpool")
LOG_TARGET = f"https://example.test/{PRIVATE}?q=Case"
CONTROL = "UnrelatedModuleRequest"


class MemorySession:
    """requests.Session yerine yalnızca urllib3'nin DEBUG kayıt biçimini üretir."""

    def __init__(self, *, rendezvous=None, fail=False):
        self.headers = {}
        self.rendezvous = rendezvous
        self.fail = fail
        self.paths = []

    def request(self, method, url, **kwargs):
        # Request.prepare() ağ, DNS, ortam proxy'leri veya netrc kullanmaz.
        prepared = requests.Request(method, url, params=kwargs.get("params")).prepare()
        self.paths.append(prepared.path_url)
        if self.rendezvous:
            self.rendezvous.wait()
            self.rendezvous.wait()
        HTTP_LOG.debug('%s://%s:%s "%s %s %s" %s %s', "https", urlsplit(url).hostname,
                       443, method, prepared.path_url, "HTTP/1.1", 200, 2)
        if self.fail:
            raise requests.ConnectionError(DETAIL)
        response = requests.Response()
        response.status_code = 200
        # VT kararı bilinsin ki tek istek yapılsın; diğer kaynaklar bu alanı okumaz.
        response._content = b'{"data": {"attributes": {"last_analysis_stats": {"harmless": 1}}}}'
        return response


def offline_lookup(name, session, target=LOG_TARGET):
    from modules.reputation.providers import AbuseIPDBProvider, OTXProvider, VirusTotalProvider
    from modules.reputation.targets import parse_target

    cls = {"otx": OTXProvider, "vt": VirusTotalProvider, "abuse": AbuseIPDBProvider}[name]
    client = cls(KEY, session=session, sleep=lambda _: None)
    return client.lookup(parse_target(target))


def encoded_url(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


@pytest.mark.parametrize(("name", "target", "marker"), [
    ("otx", LOG_TARGET, quote(LOG_TARGET, safe="")),
    ("vt", LOG_TARGET, encoded_url(LOG_TARGET)),
    ("abuse", "8.8.8.8", "8.8.8.8"),
], ids=["percent-encoded-url", "base64url", "ip-query"])
def test_transport_debug_record_hides_target(caplog, name, target, marker):
    session = MemorySession()
    with caplog.at_level(logging.DEBUG, logger=HTTP_LOG.name):
        offline_lookup(name, session, target)
    path, = session.paths
    assert marker in path
    assert_private(caplog, None, target, marker, path)


def test_transport_restores_unrelated_logging_after_error(caplog):
    from modules.reputation.providers import ProviderError

    session = MemorySession(fail=True)
    with caplog.at_level(logging.DEBUG, logger=HTTP_LOG.name):
        with pytest.raises(ProviderError):
            offline_lookup("otx", session)
        HTTP_LOG.debug("GET /%s", CONTROL)
    assert session.paths and f"GET /{CONTROL}" in caplog.messages
    assert_private(caplog, None, quote(LOG_TARGET, safe=""))


@pytest.mark.parametrize("check", ["unrelated", "both-targets"])
def test_overlapping_provider_requests_are_isolated(caplog, check):
    # İki istek aynı anda transport içinde beklerken üçüncü bağlam kayıt üretir.
    gate = Barrier(3, timeout=5)
    sessions = [MemorySession(rendezvous=gate) for _ in range(2)]
    other = "https://example.test/OtherPrivatePath"
    with caplog.at_level(logging.DEBUG, logger=HTTP_LOG.name):
        with ThreadPoolExecutor(max_workers=2) as workers:
            first = workers.submit(offline_lookup, "otx", sessions[0])
            second = workers.submit(offline_lookup, "vt", sessions[1], other)
            gate.wait()
            HTTP_LOG.debug("GET /%s", CONTROL)
            gate.wait()
            first.result()
            second.result()
    assert all(len(s.paths) == 1 for s in sessions)
    if check == "unrelated":
        assert caplog.messages.count(f"GET /{CONTROL}") == 1
    else:
        assert_private(caplog, None, quote(LOG_TARGET, safe=""), encoded_url(other), other)


@pytest.mark.parametrize("offsets", [(0,), (3,), (-5,), (3, 0, -5), (0, None)],
                         ids=["utc", "east", "west", "multiple", "naive-later-item"])
def test_nested_evidence_utc_without_mutating_shared_objects(offsets):
    from app.schemas.integration import EvidenceItem, Finding, ModuleResult
    from app.schemas.reputation import ReputationAnalyzeResponse

    instant = datetime(2026, 1, 2, 1, 30, tzinfo=timezone.utc)
    data = response_data()
    shared = ModuleResult.model_validate(data["module_result"])
    expected = []
    for index, offset in enumerate(offsets):
        moment = instant + timedelta(minutes=index)
        expected.append(moment)
        when = (moment.replace(tzinfo=None) if offset is None
                else moment.astimezone(timezone(timedelta(hours=offset))))
        item = EvidenceItem(source="openphish", entity=TARGET, description="Observation",
                            observed_at=when)
        if index % 2 == 0:
            shared.findings.append(Finding(code=f"REP_EVENT_{index}", title="Finding",
                                           rationale="Synthetic"))
        shared.findings[-1].evidence.append(item)
    data["module_result"] = shared
    before = shared.model_dump_json()
    originals = [e for f in shared.findings for e in f.evidence]
    if None in offsets:
        with pytest.raises(ValidationError):
            ReputationAnalyzeResponse.model_validate(data)
    else:
        response = ReputationAnalyzeResponse.model_validate(data)
        times = [e.observed_at for f in response.module_result.findings for e in f.evidence]
        assert times == expected
        assert all(t.utcoffset() == timedelta(0) for t in times)
    assert shared.model_dump_json() == before
    assert [e.observed_at.utcoffset() for e in originals] == [
        None if offset is None else timedelta(hours=offset) for offset in offsets
    ]
