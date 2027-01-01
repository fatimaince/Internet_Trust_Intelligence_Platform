"""R1: paylaşılan kaynaklar, istek sınırı ve zayıf uyarıların puanlanmaması."""

import time
from threading import Barrier, Thread

import pytest

from app.core import config
from app.services.reputation_analysis import run_reputation_analysis
from modules.reputation import collector
from modules.reputation.providers import (
    AbuseIPDBProvider, OpenPhishProvider, URLhausProvider, VirusTotalProvider,
)
from tests.conftest import make_response, make_session
from tests.test_reputation_provider_settings import env_file  # noqa: F401

HOST = "example.com"
IP = "9.9.9.9"


def vt(malicious=0, suspicious=0, harmless=60, results=None):
    data = {"data": {"attributes": {
        "last_analysis_stats": {
            "malicious": malicious, "suspicious": suspicious, "harmless": harmless},
        "last_analysis_results": results or {},
    }}}
    return VirusTotalProvider("k", session=make_session(make_response(json_data=data)))


def abuse(score, reports=3):
    data = {"data": {"abuseConfidenceScore": score, "totalReports": reports}}
    return AbuseIPDBProvider("k", session=make_session(make_response(json_data=data)))


def analyze(target, *providers):
    return run_reputation_analysis(target, providers=list(providers)).module_result


def codes(result):
    return {finding.code: finding for finding in result.findings}


def test_R1_01_server_reuses_providers_between_analyses(env_file):  # noqa: F811
    env_file.write_text("VIRUSTOTAL_API_KEY=first\n", encoding="utf-8")
    first, second = collector.build_providers(), collector.build_providers()
    assert [a is b for a, b in zip(first, second, strict=True)] == [True] * len(first)
    # Listeyi değiştiren bir çağıran diğer analizleri etkilemez.
    first.clear()
    assert len(collector.build_providers()) == len(second)


def test_R1_02_changed_key_or_explicit_input_builds_new_providers(env_file, monkeypatch):  # noqa: F811
    first = {p.name: p for p in collector.build_providers()}
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "changed")
    config.get_settings.cache_clear()
    second = {p.name: p for p in collector.build_providers()}
    assert second["virustotal"] is not first["virustotal"]
    assert second["virustotal"].api_key == "changed"
    explicit = collector.build_providers(env={})
    assert all(p is not second[p.name] for p in explicit)


def test_R1_03_parallel_analyses_keep_the_request_interval():
    waits = []
    provider = VirusTotalProvider("k", sleep=waits.append)
    barrier = Barrier(4)

    def call():
        barrier.wait()
        provider._throttle()

    threads = [Thread(target=call) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    # İlk istek beklemez; diğerleri sıraya girer.
    assert sorted(round(wait) for wait in waits) == [15, 30, 45]


def test_R1_04_openphish_feed_is_downloaded_once_for_parallel_analyses():
    class Session:
        headers = {}
        calls = 0

        def request(self, *args, **kwargs):
            self.calls += 1
            time.sleep(0.05)
            return make_response(text="https://phish.example/login")

    session = Session()
    provider = OpenPhishProvider(session=session)
    threads = [Thread(target=provider._load_feed) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert session.calls == 1


@pytest.mark.parametrize("counts", [(1, 0), (0, 1)])
def test_R1_05_single_virustotal_engine_is_shown_but_not_scored(counts):
    result = analyze(HOST, vt(*counts))
    assert result.risk_score == 0
    assert "REP_SUSPICIOUS_VERDICT" not in codes(result)
    weak = codes(result)["REP_WEAK_SIGNAL"]
    assert weak.severity == "info" and not weak.is_anomaly
    assert [item.source for item in weak.evidence] == ["virustotal"]


@pytest.mark.parametrize("counts, risk", [((2, 0), 35), ((1, 1), 35), ((0, 2), 35), ((3, 0), 65)])
def test_R1_06_more_engines_keep_their_existing_score(counts, risk):
    result = analyze(HOST, vt(*counts))
    assert result.risk_score == risk
    assert "REP_WEAK_SIGNAL" not in codes(result)


def test_R1_07_single_engine_without_any_clean_result_is_not_called_clean():
    result = analyze(HOST, vt(1, 0, harmless=0))
    assert result.risk_score is None
    assert {"REP_WEAK_SIGNAL", "REP_INSUFFICIENT_DATA"} <= set(codes(result))


@pytest.mark.parametrize("score, risk, weak", [
    (1, 0, True), (24, 0, True), (25, 35, False), (49, 35, False), (50, 65, False),
])
def test_R1_08_low_abuse_score_is_not_scored(score, risk, weak):
    result = analyze(IP, vt(), abuse(score))
    found = codes(result)
    points = [e.raw["risk_contribution"]["points"] for f in result.findings
              for e in f.evidence if (e.raw or {}).get("risk_contribution", {}).get("included")]
    assert max(points, default=0) == risk
    assert ("REP_WEAK_SIGNAL" in found) is weak


def test_R1_09_low_abuse_score_alone_is_not_called_clean():
    assert analyze(IP, abuse(10)).risk_score is None


def test_R1_10_weak_signal_does_not_hide_a_direct_threat():
    target = "https://example.com/login"
    feed = OpenPhishProvider(session=make_session(make_response(text=target)))
    result = analyze(target, vt(1), feed)
    assert result.risk_score == 65
    assert {"REP_MALICIOUS_VERDICT", "REP_WEAK_SIGNAL"} <= set(codes(result))


def test_R1_11_clean_or_unlisted_sources_have_no_weak_signal():
    clean = URLhausProvider("k", session=make_session(
        make_response(json_data={"query_status": "no_results"})))
    result = analyze(HOST, vt(), clean)
    assert result.risk_score == 0
    assert "REP_WEAK_SIGNAL" not in codes(result)
