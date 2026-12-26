from pathlib import Path
import subprocess

from modules.infrastructure.collectors.cymru import CymruAsnClient
from modules.infrastructure.collectors.errors import DnsNoData
from modules.infrastructure.collectors.service import InfrastructureCollector
from modules.infrastructure.collectors.transport import AddressAnswer, TxtAnswer
from scripts import verify_setup
from scripts.verify_setup import pipeline_summary
from tests.infrastructure.fakes_dns import FakeTransport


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


def test_run_tests_uses_repository_root_tests_directory(monkeypatch):
    captured = {}
    completed = subprocess.CompletedProcess(args=[], returncode=0, stdout="665 passed", stderr="")

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["cwd"] = kwargs.get("cwd")
        return completed

    monkeypatch.setattr(verify_setup.subprocess, "run", fake_run)
    verify_setup.run_tests()

    repo_root = Path(__file__).resolve().parents[2]
    assert str(repo_root / "tests") in captured["command"]
    assert captured["cwd"] == repo_root
    assert "asyncio_default_fixture_loop_scope=function" in captured["command"]
