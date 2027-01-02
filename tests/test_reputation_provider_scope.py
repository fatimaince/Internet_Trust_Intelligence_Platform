"""P01–P14. Gerçek ayrıştırıcılar ve sekiz dosyanın ortak çevrimdışı yardımcıları."""

import socket
import sqlite3
from dataclasses import dataclass
from uuid import UUID
from unittest.mock import Mock

import dotenv
import pytest
import requests

from common import envelope
from modules.reputation import collector
from modules.reputation.analyzers.engine import analyze_reputation
from modules.reputation.providers import (
    AbuseIPDBProvider, BaseProvider, OpenPhishProvider, OTXProvider,
    ProviderResult, URLhausProvider, VirusTotalProvider,
)
from modules.reputation.scoring.context import build_scoring_context
from modules.reputation.scoring.engine import score_reputation
from modules.reputation.targets import parse_target
from .conftest import make_response, make_session

ASSESSMENT = UUID("a0000000-0000-4000-8000-000000000001")
HOST = "hosting.example.test"
URL = f"https://{HOST}/user-a/Download?file=Sample"
OTHER = f"https://{HOST}/user-b/other"
# Sadece parse_target'ın global IP doğrulaması için. Soketler kapalıdır.
IP = "2001:4860:abcd::1234"


def forbidden(*args, **kwargs):
    pytest.fail("Çevrimdışı testte beklenmeyen dış erişim veya kayıt girişimi")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    for owner, names in (
        (socket, ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection")),
        (socket.socket, ("connect", "connect_ex", "sendto")),
        (requests.Session, ("request", "send")),
        (sqlite3, ("connect",)),
        (sqlite3.dbapi2, ("connect",)),
        (dotenv, ("load_dotenv", "dotenv_values")),
        (dotenv.main, ("load_dotenv", "dotenv_values")),
        (collector, ("save_json", "save_record", "build_providers")),
        (envelope, ("save_record",)),
    ):
        for name in names:
            monkeypatch.setattr(owner, name, forbidden)
    from app.services import reputation_analysis

    monkeypatch.setattr(reputation_analysis, "build_providers", forbidden)


def adapter(cls, payload=None, *, feed=""):
    session = make_session(make_response(json_data=payload, text=feed))
    args = () if cls is OpenPhishProvider else ("synthetic",)
    return cls(*args, session=session, sleep=forbidden)


def row(url=URL, status="online", **metadata):
    data = {"url": url, "threat": "malware_download", **metadata}
    if status is not None:
        data["url_status"] = status
    return data


def host_feed(*rows):
    return adapter(URLhausProvider, {"query_status": "ok", "urls": list(rows)})


def exact(status="online", *, url=URL, **metadata):
    return adapter(URLhausProvider, {"query_status": "ok", **row(url, status, **metadata)})


def phish(*urls):
    return adapter(OpenPhishProvider, feed="\n".join(urls))


def pulse(name="Campaign A", families=(), *, phishing=True):
    return {
        "name": name, "tags": ["phishing"] if phishing else [],
        "malware_families": [{"display_name": family} for family in families],
    }


def otx(*pulses, validation=()):
    return adapter(OTXProvider, {
        "pulse_info": {"count": len(pulses), "pulses": list(pulses)},
        "validation": list(validation),
    })


def vt(malicious=0, harmless=0):
    attrs = {
        "last_analysis_stats": {"malicious": malicious, "harmless": harmless},
        "last_analysis_results": {
            f"engine-{i}": {"category": "malicious", "result": "malware"}
            for i in range(malicious)
        },
    }
    provider = adapter(VirusTotalProvider, {"data": {"attributes": attrs}})
    # Kararsız bir URL'de sitesi de sorulur; VT onu da tanımıyor.
    provider.session.request.side_effect = [
        make_response(json_data={"data": {"attributes": attrs}}), make_response(404),
    ]
    provider._sleep = lambda _: None  # iki istek arasındaki kota beklemesi
    return provider


def stub(name, verdict="unknown", **fields):
    provider = Mock(spec=BaseProvider)
    provider.name = name
    provider.configured = True
    provider.supports.return_value = True
    provider.lookup.return_value = ProviderResult(name, verdict, **fields)
    return provider


def collect(target, *providers):
    record, evidence = collector.collect_with_evidence(target, str(ASSESSMENT), list(providers))
    # Bir adaptör hatası "kanıt yok" testini yanlışlıkla geçirmesin.
    assert record["collection_status"] == "success", record["error"]
    assert set(record["sources"]) == {p.name for p in providers}
    return record, evidence


@dataclass(frozen=True)
class Run:
    record: dict
    evidence: object
    analysis: object
    context: object
    scores: object

    @property
    def included(self):
        return [c for c in self.scores.risk.contributions if c.included]

    @property
    def codes(self):
        return {f.code for f in self.analysis.findings}


def evaluate(record, evidence, *, expected=None, history=None):
    context = build_scoring_context(
        record, evidence_context=evidence,
        expected_providers=record["sources"] if expected is None else expected,
    )
    analysis = analyze_reputation(record, history=history)
    return Run(record, evidence, analysis, context, score_reputation(analysis, context))


def run(target, *providers):
    return evaluate(*collect(target, *providers))


def observations(evidence, category):
    return [
        obs for provider in evidence.providers for obs in provider.observations
        if obs.indicator_category == category
    ]


def field(obj, name):
    assert hasattr(obj, name), f"Eksik kanıt alanı: {type(obj).__name__}.{name}"
    return getattr(obj, name)


def test_P01_phishing_title_is_not_a_direct_indicator():
    result = run(URL, otx(pulse()))
    assert "REP_PHISHING_DETECTED" not in result.codes
    assert not result.included


def test_P02_malware_family_is_not_infection_of_target():
    result = run(URL, otx(pulse(families=["Family X"], phishing=False)))
    assert "REP_MALWARE_DETECTED" not in result.codes
    assert not result.included


def test_P03_same_pulse_retains_both_context_values():
    result = run(URL, otx(pulse(families=["Family X"])))
    values = {(o.value_type, o.value) for o in result.evidence.providers[0].observations}
    assert {("pulse_name", "Campaign A"), ("malware_family", "Family X")} <= values
    assert not result.included


def test_P04_more_campaign_mentions_cannot_raise_risk():
    mentions = [pulse(f"Campaign {i}", [f"Family {i}"]) for i in range(12)]
    one = run(URL, otx(mentions[0]))
    many = run(URL, otx(*mentions))
    assert one.scores.risk.score == many.scores.risk.score
    assert not one.included and not many.included


def test_P05_unspecified_ip_validation_does_not_prove_harmless():
    provider = otx(validation=[{"source": "synthetic-directory"}])
    assert provider.lookup(parse_target(IP)).verdict == "unknown"


def test_P06_one_online_child_does_not_condemn_domain():
    result = host_feed(row()).lookup(parse_target(HOST))
    assert result.verdict != "malicious"
    assert URL in result.malware_indicators


def test_P07_offline_children_are_not_active_domain_threats():
    result = run(HOST, host_feed(row(status="offline")))
    assert not result.included
    assert result.scores.risk.score is None


def test_P08_mixed_host_results_keep_activity_per_url():
    _, evidence = collect(HOST, host_feed(row(), row(OTHER, "offline")))
    states = {o.value: field(o, "activity") for o in observations(evidence, "malware")}
    assert states == {URL: "online", OTHER: "offline"}


def test_P09_online_exact_url_is_still_malicious():
    result = exact().lookup(parse_target(URL))
    assert result.verdict == "malicious"
    assert result.malware_indicators == [URL]


def test_P10_offline_exact_url_is_not_currently_malicious():
    result = exact("offline").lookup(parse_target(URL))
    assert result.verdict != "malicious"
    assert URL in result.malware_indicators


def test_P11_openphish_host_match_is_hosted_content():
    result = phish(URL, OTHER).lookup(parse_target(HOST))
    assert result.verdict != "malicious"
    assert set(result.phishing_indicators) == {URL, OTHER}


def test_P12_openphish_exact_url_still_detected():
    result = phish(OTHER, URL).lookup(parse_target(URL))
    assert result.verdict == "malicious"
    assert result.phishing_indicators == [URL]


def test_P13_single_engine_does_not_create_malware_evidence():
    result = vt(malicious=1, harmless=80).lookup(parse_target(URL))
    assert result.verdict == "harmless"
    assert not result.malware_indicators and not result.phishing_indicators


def test_P14_abuseipdb_never_queries_domain():
    abuse = adapter(AbuseIPDBProvider, {"data": {"abuseConfidenceScore": 90}})
    record, _ = collector.collect_with_evidence(HOST, str(ASSESSMENT), [abuse, vt(harmless=5)])
    abuse.session.request.assert_not_called()
    assert record["collection_status"] == "success"
    assert record["sources"] == ["virustotal"]
