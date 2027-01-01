"""Kaynak (provider) testleri - gerÃ§ek API'ye gitmez, sahte yanÄ±t kullanÄ±r."""
import pytest
from tests.conftest import make_response, make_session

from modules.reputation.providers import (AbuseIPDBProvider, NotApplicable,
                                          OpenPhishProvider, OTXProvider,
                                          ProviderError, URLhausProvider,
                                          VirusTotalProvider)
from modules.reputation.providers.virustotal import url_id
from modules.reputation.targets import parse_target

DOMAIN = parse_target("evil.example")
IP = parse_target("185.220.101.4")
URL = parse_target("http://evil.example/login")


# --- ortak HTTP davranÄ±ÅŸÄ± ------------------------------------------------

def test_unauthorized_not_retried(no_sleep):
    s = make_session(make_response(401))
    with pytest.raises(ProviderError, match="yetkisiz"):
        URLhausProvider("BAD", session=s, sleep=no_sleep).lookup(DOMAIN)
    assert s.request.call_count == 1


def test_rate_limit_retried_then_fails(no_sleep):
    s = make_session(*[make_response(429)] * 3)
    with pytest.raises(ProviderError, match="3 denemede"):
        URLhausProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN)
    assert s.request.call_count == 3


def test_rate_limit_then_success(no_sleep):
    s = make_session(make_response(429), make_response(json_data={"query_status": "no_results"}))
    r = URLhausProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN)
    assert r.verdict == "unknown"


def test_virustotal_waits_between_requests():
    waits = []
    s = make_session(make_response(404), make_response(404))
    vt = VirusTotalProvider("K", session=s, sleep=waits.append)
    vt.lookup(DOMAIN)
    assert waits == []                      # ilk istekte beklemez
    vt.lookup(IP)
    assert len(waits) == 1 and 10 < waits[0] <= 15


# --- URLhaus -------------------------------------------------------------

def test_urlhaus_host_listed(no_sleep):
    data = {
        "query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/host/evil.example/",
        "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
        "urls": [{"url": "http://evil.example/a.exe", "url_status": "online", "threat": "malware_download"},
                 {"url": "http://evil.example/b.exe", "url_status": "offline", "threat": "malware_download"}],
    }
    s = make_session(make_response(json_data=data))
    r = URLhausProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN)
    assert s.headers["Auth-Key"] == "K"
    assert s.request.call_args.kwargs["data"] == {"host": "evil.example"}
    # Host listesindeki URL'ler domainin kendisini zararli yapmaz.
    assert r.verdict == "unknown"
    assert r.threat_type is None
    assert r.blacklist_matches == []
    assert r.malware_indicators == ["http://evil.example/a.exe", "http://evil.example/b.exe"]
    assert {u: state for u, (state, _) in r.url_metadata.items()} == {
        "http://evil.example/a.exe": "online", "http://evil.example/b.exe": "offline",
    }


@pytest.mark.parametrize("status, verdict, lists", [
    ("online", "malicious", ["urlhaus", "spamhaus_dbl"]),
    ("offline", "unknown", []),
])
def test_urlhaus_exact_url_verdict_follows_activity(no_sleep, status, verdict, lists):
    data = {
        "query_status": "ok", "url": URL.original, "url_status": status,
        "threat": "malware_download",
        "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
    }
    s = make_session(make_response(json_data=data))
    r = URLhausProvider("K", session=s, sleep=no_sleep).lookup(URL)
    assert r.verdict == verdict
    assert r.blacklist_matches == lists
    assert r.malware_indicators == [URL.original]
    assert r.threat_type == ("malware_download" if status == "online" else None)


def test_urlhaus_url_lookup_uses_url_endpoint(no_sleep):
    s = make_session(make_response(json_data={"query_status": "no_results"}))
    URLhausProvider("K", session=s, sleep=no_sleep).lookup(URL)
    assert s.request.call_args.args[1].endswith("/url/")


def test_urlhaus_bad_status(no_sleep):
    s = make_session(make_response(json_data={"query_status": "unknown_auth_key"}))
    with pytest.raises(ProviderError):
        URLhausProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN)


# --- VirusTotal ----------------------------------------------------------

def test_virustotal_not_found_is_unknown(no_sleep):
    s = make_session(make_response(404))
    r = VirusTotalProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN)
    assert r.verdict == "unknown"
    assert r.reference == "https://www.virustotal.com/gui/domain/evil.example"


def test_virustotal_phishing(no_sleep):
    data = {"data": {"attributes": {
        "last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 60},
        "last_analysis_results": {
            "A": {"category": "malicious", "result": "phishing"},
            "B": {"category": "malicious", "result": "phishing"},
            "C": {"category": "malicious", "result": "malware"},
            "D": {"category": "harmless", "result": "clean"},
        }}}}
    s = make_session(make_response(json_data=data))
    r = VirusTotalProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN)
    assert (r.verdict, r.threat_type) == ("malicious", "phishing")
    assert r.phishing_indicators == ["evil.example"]
    assert r.malware_indicators == ["evil.example"]


def _vt_stats(malicious=0, suspicious=0, harmless=60, results=None):
    return {"data": {"attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious, "harmless": harmless},
        "last_analysis_results": results or {},
    }}}


@pytest.mark.parametrize("malicious,suspicious,verdict", [
    (10, 0, "malicious"),   # 183.195.135.222: 10/92 (AbuseIPDB %100)
    (3, 0, "malicious"),    # eÅŸik
    (2, 3, "suspicious"),   # 72.205.170.41: 2/92 + 3 ÅŸÃ¼pheli
    (2, 0, "suspicious"),   # 60.22.87.70: 2/92
    (1, 0, "harmless"),     # 8.8.8.8: 1/92 (yanlÄ±ÅŸ alarm)
    (0, 1, "harmless"),     # tek motor: bilgi olarak gösterilir
    (0, 0, "harmless"),
])
def test_virustotal_engine_threshold(no_sleep, malicious, suspicious, verdict):
    s = make_session(make_response(json_data=_vt_stats(malicious, suspicious)))
    assert VirusTotalProvider("K", session=s, sleep=no_sleep).lookup(IP).verdict == verdict


def test_virustotal_single_engine_not_listed_as_evidence(no_sleep):
    """8.8.8.8 vakasÄ±: tek motorun iÅŸareti hedefi gÃ¶sterge listelerine sokmamalÄ±."""
    data = _vt_stats(1, 0, 70, {"Synthient": {"category": "malicious", "result": "malicious"}})
    s = make_session(make_response(json_data=data))
    r = VirusTotalProvider("K", session=s, sleep=no_sleep).lookup(parse_target("8.8.8.8"))
    assert r.verdict == "harmless"
    assert r.threat_type
    assert r.malware_indicators == [] and r.phishing_indicators == []


def test_virustotal_clean(no_sleep):
    data = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70}}}}
    s = make_session(make_response(json_data=data))
    r = VirusTotalProvider("K", session=s, sleep=no_sleep).lookup(IP)
    assert (r.verdict, r.threat_type) == ("harmless", None)
    assert "/ip_addresses/185.220.101.4" in s.request.call_args.args[1]


def test_virustotal_url_id():
    assert url_id("http://evil.example/login") == "aHR0cDovL2V2aWwuZXhhbXBsZS9sb2dpbg"


# --- AlienVault OTX ------------------------------------------------------

def test_otx_pulses_phishing(no_sleep):
    data = {"pulse_info": {"count": 2, "pulses": [
        {"name": "Phishing campaign X", "tags": ["Phishing", "bank"], "malware_families": []},
        {"name": "Botnet", "tags": [], "malware_families": [{"display_name": "Mirai"}]},
    ]}, "validation": []}
    s = make_session(make_response(json_data=data))
    r = OTXProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN)
    assert (r.verdict, r.threat_type) == ("unknown", "phishing")
    assert r.phishing_indicators == ["Phishing campaign X"]
    assert r.malware_indicators == ["Mirai"]
    assert s.headers["X-OTX-API-KEY"] == "K"


def _otx_whitelist(domain):
    return {"pulse_info": {"count": 0, "pulses": []},
            "validation": [{"source": "majestic", "message": f"Whitelisted domain {domain}",
                            "name": "Whitelisted domain"}]}


def test_otx_whitelisted_exact_domain(no_sleep):
    s = make_session(make_response(json_data=_otx_whitelist("evil.example")))
    assert OTXProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN).verdict == "harmless"


@pytest.mark.parametrize("validation, verdict", [
    ({"source": "whitelist", "message": "Whitelisted IP 185.220.101.4"}, "harmless"),
    ({"source": "whitelist", "message": "Whitelisted IP 192.0.2.1"}, "unknown"),
    # Gercek yanit (2027-01-01, 8.8.8.8): tum IP blogunu anlatir, tek IP'yi degil.
    ({"source": "whitelist", "name": "Whitelisted IP",
      "message": "contained in whitelisted prefix"}, "unknown"),
    ({"source": "akamai"}, "unknown"),
])
def test_otx_ip_whitelist_must_name_the_target(no_sleep, validation, verdict):
    data = {"pulse_info": {"count": 0, "pulses": []}, "validation": [validation]}
    s = make_session(make_response(json_data=data))
    assert OTXProvider("K", session=s, sleep=no_sleep).lookup(IP).verdict == verdict


@pytest.mark.parametrize("target", [
    # GerÃ§ek vaka (2026-12-04): square.site Ã¼zerindeki phishing sayfasÄ±
    "http://eng-upholld-en.square.site/",
    "eng-upholld-en.square.site",
])
def test_otx_parent_platform_whitelist_is_not_harmless(no_sleep, target):
    """Beyaz listedeki platform (square.site) Ã¼zerindeki sayfa/alt alan adÄ± zararsÄ±z sayÄ±lmamalÄ±."""
    s = make_session(make_response(json_data=_otx_whitelist("square.site")))
    assert OTXProvider("K", session=s, sleep=no_sleep).lookup(parse_target(target)).verdict == "unknown"


def test_otx_url_on_whitelisted_domain_is_not_harmless(no_sleep):
    s = make_session(make_response(json_data=_otx_whitelist("evil.example")))
    assert OTXProvider("K", session=s, sleep=no_sleep).lookup(URL).verdict == "unknown"


def test_otx_whitelist_without_message_is_not_harmless_for_domain(no_sleep):
    data = {"pulse_info": {"count": 0, "pulses": []}, "validation": [{"source": "majestic"}]}
    s = make_session(make_response(json_data=data))
    assert OTXProvider("K", session=s, sleep=no_sleep).lookup(DOMAIN).verdict == "unknown"


def test_otx_ip_endpoint(no_sleep):
    s = make_session(make_response(json_data={"pulse_info": {"pulses": []}}))
    OTXProvider("K", session=s, sleep=no_sleep).lookup(IP)
    assert "/indicators/IPv4/185.220.101.4/general" in s.request.call_args.args[1]


# --- AbuseIPDB -----------------------------------------------------------

def test_abuseipdb_only_ip():
    with pytest.raises(NotApplicable):
        AbuseIPDBProvider("K", session=make_session()).lookup(DOMAIN)


@pytest.mark.parametrize("payload,verdict,blacklisted", [
    ({"abuseConfidenceScore": 100, "totalReports": 50}, "malicious", True),
    ({"abuseConfidenceScore": 25, "totalReports": 2}, "suspicious", False),
    ({"abuseConfidenceScore": 20, "totalReports": 2}, "unknown", False),
    ({"abuseConfidenceScore": 0, "totalReports": 0}, "unknown", False),
    ({"abuseConfidenceScore": 0, "totalReports": 0, "isWhitelisted": True}, "harmless", False),
])
def test_abuseipdb_verdicts(no_sleep, payload, verdict, blacklisted):
    s = make_session(make_response(json_data={"data": payload}))
    r = AbuseIPDBProvider("K", session=s, sleep=no_sleep).lookup(IP)
    assert r.verdict == verdict
    assert (r.blacklist_matches == ["abuseipdb"]) is blacklisted


def test_abuseipdb_api_error(no_sleep):
    s = make_session(make_response(json_data={"errors": [{"detail": "Daily rate limit exceeded"}]}))
    with pytest.raises(ProviderError):
        AbuseIPDBProvider("K", session=s, sleep=no_sleep).lookup(IP)


# --- OpenPhish -----------------------------------------------------------

FEED = "https://evil.example/login\nhttps://other.example/x\nhttps://evil.example/verify\n"


def test_openphish_host_match(no_sleep):
    s = make_session(make_response(text=FEED))
    r = OpenPhishProvider(session=s, sleep=no_sleep).lookup(DOMAIN)
    # Ayni hosttaki sayfalar baglamdir. Karar yalnizca tam URL icin verilir.
    assert (r.verdict, r.threat_type) == ("unknown", "phishing")
    assert r.phishing_indicators == ["https://evil.example/login", "https://evil.example/verify"]
    assert r.blacklist_matches == []


def test_openphish_exact_url_match(no_sleep):
    s = make_session(make_response(text=FEED))
    target = parse_target("https://evil.example/login")
    r = OpenPhishProvider(session=s, sleep=no_sleep).lookup(target)
    assert (r.verdict, r.threat_type) == ("malicious", "phishing")
    assert r.phishing_indicators == ["https://evil.example/login"]
    assert r.blacklist_matches == ["openphish"]


def test_openphish_feed_cached(no_sleep):
    s = make_session(make_response(text=FEED))
    p = OpenPhishProvider(session=s, sleep=no_sleep)
    p.lookup(DOMAIN)
    p.lookup(parse_target("clean.example"))
    assert s.request.call_count == 1


def test_openphish_no_match(no_sleep):
    s = make_session(make_response(text=FEED))
    r = OpenPhishProvider(session=s, sleep=no_sleep).lookup(parse_target("clean.example"))
    assert r.verdict == "unknown" and r.phishing_indicators == []

