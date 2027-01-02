"""R2: tanınmayan sayfalar, eski taramalar ve yanıt vermeyen kaynaklar."""

import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
import requests

from app.services.reputation_analysis import run_reputation_analysis
from modules.reputation import collector
from modules.reputation.providers import (
    ProviderError, ProviderResult, URLhausProvider, VirusTotalProvider,
)
from modules.reputation.providers.virustotal import url_id
from modules.reputation.targets import parse_target
from tests.conftest import make_response, make_session
from tests.test_reputation_live_quality import codes

PAGE = "https://site.example.com/login"
API = "https://www.virustotal.com/api/v3/"


def report(malicious=0, harmless=60, age_days=1, **extra):
    attributes = {
        "last_analysis_stats": {"malicious": malicious, "suspicious": 0, "harmless": harmless},
        **extra,
    }
    if age_days is not None:
        when = datetime.now(timezone.utc) - timedelta(days=age_days)
        attributes["last_analysis_date"] = int(when.timestamp())
    return make_response(json_data={"data": {"attributes": attributes}})


def missing():
    return make_response(404)


def vt(*responses):
    return VirusTotalProvider("k", session=make_session(*responses), sleep=lambda _: None)


def asked(provider):
    return [call.args[1].removeprefix(API) for call in provider.session.request.call_args_list]


def analyze(target, *providers):
    return run_reputation_analysis(target, providers=list(providers))


# --- Sayfa tanınmıyorsa sitesine bakılır ----------------------------------

@pytest.mark.parametrize("engines", [2, 15])
def test_R2_01_unknown_page_on_a_flagged_site_is_suspicious(engines):
    provider = vt(missing(), report(engines))
    result = analyze(PAGE, provider).module_result
    assert asked(provider) == ["urls/" + url_id(PAGE), "domains/site.example.com"]
    # Site kararı sayfaya "zararlı" diye taşınmaz.
    assert result.risk_score == 35
    found = codes(result)
    assert "REP_MALICIOUS_VERDICT" not in found and "REP_INSUFFICIENT_DATA" not in found
    assert found["REP_SITE_VERDICT"].severity == "info"
    assert [e.source for e in found["REP_SITE_VERDICT"].evidence] == ["virustotal"]


@pytest.mark.parametrize("site", [report(0), report(1), missing()])
def test_R2_02_unknown_page_is_not_called_clean_because_of_its_site(site):
    result = analyze(PAGE, vt(missing(), site)).module_result
    assert result.risk_score is None
    assert "REP_SITE_VERDICT" not in codes(result)


def test_R2_03_known_page_does_not_use_a_second_request():
    for page, risk in ((report(0), 0), (report(5), 65)):
        provider = vt(page)
        assert analyze(PAGE, provider).module_result.risk_score == risk
        assert len(asked(provider)) == 1


def test_R2_04_unknown_domain_is_asked_once():
    provider = vt(missing())
    assert analyze("site.example.com", provider).module_result.risk_score is None
    assert asked(provider) == ["domains/site.example.com"]


def test_R2_05_page_on_an_ip_uses_the_ip_report():
    provider = vt(missing(), report(4))
    assert analyze("http://9.9.9.9/a", provider).module_result.risk_score == 35
    assert asked(provider)[1] == "ip_addresses/9.9.9.9"


def test_R2_15_site_request_hides_the_target_in_transport_logs(caplog):
    import logging

    class Session:
        headers = {}

        def request(self, method, url, **kwargs):
            logging.getLogger("urllib3.connectionpool").debug("GET %s", url)
            return missing()

    with caplog.at_level(logging.DEBUG):
        VirusTotalProvider("k", session=Session(), sleep=lambda _: None).lookup(parse_target(PAGE))
    assert "site.example.com" not in caplog.text and url_id(PAGE) not in caplog.text


# --- VirusTotal standart adresi --------------------------------------------

@pytest.mark.parametrize("given, sent", [
    ("https://example.com", "https://example.com/"),
    ("https://EXAMPLE.com:443/Login?A=b", "https://example.com/Login?A=b"),
    ("http://example.com:8080/a/", "http://example.com:8080/a/"),
    ("http://[2606:4700::1111]/x", "http://[2606:4700::1111]/x"),
])
def test_R2_06_virustotal_gets_the_standard_form_of_a_url(given, sent):
    provider = vt(report())
    provider.lookup(parse_target(given))
    assert asked(provider) == ["urls/" + url_id(sent)]


# --- Eski tarama -------------------------------------------------------------

def test_R2_07_old_clean_scan_is_not_proof_of_a_clean_target():
    result = analyze("example.com", vt(report(0, age_days=400))).module_result
    assert result.risk_score is None
    found = codes(result)
    assert found["REP_OUTDATED_SCAN"].severity == "info"
    assert "REP_WEAK_SIGNAL" not in found


@pytest.mark.parametrize("age", [1, 179, None])
def test_R2_08_recent_or_undated_clean_scan_stays_clean(age):
    result = analyze("example.com", vt(report(0, age_days=age))).module_result
    assert result.risk_score == 0
    assert "REP_OUTDATED_SCAN" not in codes(result)


def test_R2_09_old_threat_is_still_a_threat():
    assert analyze("example.com", vt(report(5, age_days=400))).module_result.risk_score == 65


@pytest.mark.parametrize("value", ["yesterday", True, -5, 10**30])
def test_R2_10_invalid_scan_date_is_treated_as_undated(value):
    provider = vt(report(0, age_days=None, last_analysis_date=value))
    assert provider.lookup(parse_target("example.com")).verdict == "harmless"


# --- Süre sınırı ---------------------------------------------------------------

class Source:
    requires_key = False
    configured = True

    def __init__(self, name, action):
        self.name, self.action = name, action

    def supports(self, target):
        return True

    def lookup(self, target):
        return self.action()


def clean(name):
    return lambda: ProviderResult(provider=name, verdict="harmless")


def test_R2_11_sources_run_together_and_keep_their_order():
    barrier = threading.Barrier(3, timeout=5)

    def together(name):
        def action():
            barrier.wait()
            time.sleep({"a": 0.1, "b": 0.05, "c": 0}[name])
            return ProviderResult(provider=name, verdict="harmless")
        return action

    record = collector.collect("example.com", "11111111-1111-4111-8111-111111111111",
                               [Source(n, together(n)) for n in "abc"])
    assert record["collection_status"] == "success"
    assert record["sources"] == ["a", "b", "c"]


def test_R2_12_slow_source_does_not_hold_back_the_others(monkeypatch):
    monkeypatch.setattr(collector, "COLLECTION_SECONDS", 0.2)
    release = threading.Event()

    def slow():
        release.wait(5)
        return ProviderResult(provider="slow", verdict="malicious")

    start = time.monotonic()
    try:
        record = collector.collect("example.com", "11111111-1111-4111-8111-111111111111",
                                   [Source("slow", slow), Source("fast", clean("fast"))])
    finally:
        release.set()
    assert time.monotonic() - start < 2
    assert record["collection_status"] == "partial" and record["sources"] == ["fast"]
    assert record["error"] == "slow: zamanında yanıt vermedi"


def test_R2_13_no_retry_or_quota_wait_after_the_deadline(monkeypatch):
    monkeypatch.setattr(collector, "COLLECTION_SECONDS", 1)
    waits = []
    provider = URLhausProvider("k", session=make_session(*[requests.Timeout()] * 3), sleep=waits.append)
    quota = VirusTotalProvider("k", session=make_session(report()), sleep=waits.append)
    quota._last_call = before = time.monotonic()
    record = collector.collect("example.com", "11111111-1111-4111-8111-111111111111", [provider, quota])
    assert record["collection_status"] == "failed"
    assert waits == []
    assert provider.session.request.call_count == 1
    assert provider.session.request.call_args.kwargs["timeout"] <= 1
    # Kullanılmayan sıra, sonraki analizi bekletmez.
    assert quota.session.request.call_count == 0 and quota._last_call == before


def test_R2_14_direct_lookup_has_no_deadline():
    provider = URLhausProvider("k", session=make_session(*[requests.Timeout()] * 3), sleep=lambda _: None)
    with pytest.raises(ProviderError, match="3 denemede"):
        provider.lookup(parse_target("example.com"))
    assert provider.session.request.call_args.kwargs["timeout"] == provider.timeout
