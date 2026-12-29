from app.infrastructure.collectors.cymru import CymruAsnClient
from app.infrastructure.collectors.errors import DnsNoData
from app.infrastructure.collectors.service import InfrastructureCollector
from app.infrastructure.collectors.transport import AddressAnswer, TxtAnswer
from scripts.verify_setup import pipeline_summary, read_env_value
from tests.fakes_dns import FakeTransport


def _collector(responses):
    t = FakeTransport(responses)
    ns = lambda _: None
    return InfrastructureCollector(t, CymruAsnClient(t, sleep=ns, retry_attempts=1), retry_attempts=1, sleep=ns)


def test_pipeline_summary_end_to_end_with_fake_network():
    col = _collector({
        ("example.com", "A"): AddressAnswer(["216.90.108.31"], 300), ("example.com", "AAAA"): DnsNoData("x"),
        ("31.108.90.216.origin.asn.cymru.com", "TXT"): TxtAnswer(['"23028 | 216.90.108.0/24 | US | arin | 1998-09-25"'], 14400),
        ("AS23028.asn.cymru.com", "TXT"): TxtAnswer(['"23028 | US | arin | 2002-01-04 | TEAM-CYMRU - Team Cymru Inc., US"'], 86400)})
    r = pipeline_summary(col, "example.com")
    assert r["cleaned"].dns_status == "resolved" and r["features"].asn.lookup_ok_count == 1
    assert r["scores"].risk.score == 0.0 and r["scores"].confidence.level in ("medium", "high")
    assert all(any(e.finding_code == f.code for e in r["evidence"]) for f in r["analysis"].findings)


def test_pipeline_summary_nxdomain_is_not_assessable():
    r = pipeline_summary(_collector({}), "yok.example")
    assert r["cleaned"].dns_status == "nxdomain" and r["scores"].risk.score is None


def test_read_env_value_parses_simple_env_files(tmp_path=None):
    import tempfile, pathlib
    d = pathlib.Path(tempfile.mkdtemp())
    f = d / ".env"
    f.write_text('# yorum\nBACKEND_URL=http://localhost:8000\nAPI_KEY="abc 123"\nBOS=\n', encoding="utf-8")
    assert read_env_value(f, "API_KEY") == "abc 123"
    assert read_env_value(f, "BACKEND_URL") == "http://localhost:8000"
    assert read_env_value(f, "BOS") == ""
    assert read_env_value(f, "YOK") is None
    assert read_env_value(d / "yok.env", "API_KEY") is None
