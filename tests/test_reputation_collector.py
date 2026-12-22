"""Toplayıcı: kaynak sonuçlarını ortak JSON zarfına doğru yerleştiriyor mu?"""
import json
import uuid
from modules.reputation.providers import AbuseIPDBProvider
import pytest

from modules.reputation import __main__ as cli
from modules.reputation.collector import build_providers, collect, save_json
from common.envelope import CollectionEnvelope
from modules.reputation.providers import (BaseProvider, NotApplicable,
                                          ProviderError, ProviderResult)

AID = str(uuid.uuid4())


class Fake(BaseProvider):
    def __init__(self, name, result=None, exc=None, key="K"):
        super().__init__(api_key=key)
        self.name, self._result, self._exc = name, result, exc
        self.requires_key = True

    def lookup(self, target):
        if self._exc:
            raise self._exc
        return self._result


def ok(name, **kw):
    return Fake(name, ProviderResult(provider=name, **kw))


def test_success_record_follows_standard():
    rec = collect("evil.example", AID, [
        ok("urlhaus", verdict="malicious", threat_type="malware_download",
           blacklist_matches=["urlhaus"], malware_indicators=["http://evil.example/a.exe"]),
        ok("openphish", verdict="malicious", threat_type="phishing",
           blacklist_matches=["openphish"], phishing_indicators=["https://evil.example/login"]),
    ])
    CollectionEnvelope(**rec)                                # şemaya uygun
    assert rec["module"] == "reputation"
    assert rec["assessment_id"] == AID
    assert rec["target"] == "evil.example"
    assert rec["collection_status"] == "success"
    assert rec["sources"] == ["urlhaus", "openphish"]
    assert rec["error"] is None
    assert rec["normalized_data"] is None and rec["analysis_result"] is None
    raw = rec["raw_data"]
    assert [i["provider"] for i in raw["indicators"]] == ["urlhaus", "openphish"]
    assert set(raw["indicators"][0]) == {"provider", "verdict", "threat_type", "reference"}
    assert raw["blacklist_matches"] == ["urlhaus", "openphish"]
    assert raw["phishing_indicators"] == ["https://evil.example/login"]
    assert raw["malware_indicators"] == ["http://evil.example/a.exe"]


def test_partial_when_one_provider_fails():
    rec = collect("evil.example", AID, [
        ok("urlhaus", verdict="unknown"),
        Fake("virustotal", exc=ProviderError("3 denemede başarısız (HTTP 429)")),
    ])
    assert rec["collection_status"] == "partial"
    assert rec["sources"] == ["urlhaus"]
    assert rec["error"] == "virustotal: 3 denemede başarısız (HTTP 429)"


def test_missing_key_reported_and_skipped():
    rec = collect("evil.example", AID, [ok("openphish", verdict="unknown"), Fake("otx", key="")])
    assert rec["collection_status"] == "partial"
    assert "otx: API anahtarı tanımlı değil" in rec["error"]


def test_not_applicable_is_not_an_error():
    rec = collect("evil.example", AID, [ok("urlhaus", verdict="unknown"),
                                         Fake("abuseipdb", exc=NotApplicable())])
    assert rec["collection_status"] == "success"
    assert rec["sources"] == ["urlhaus"]


def test_failed_when_all_fail():
    rec = collect("evil.example", AID, [Fake("urlhaus", exc=ProviderError("HTTP 500"))])
    assert rec["collection_status"] == "failed"
    assert rec["sources"] == []
    assert rec["raw_data"]["indicators"] == []


def test_unexpected_exception_does_not_crash():
    rec = collect("evil.example", AID, [ok("openphish", verdict="unknown"),
                                         Fake("vt", exc=KeyError("data"))])
    assert rec["collection_status"] == "partial"
    assert "beklenmeyen hata" in rec["error"]


def test_private_target_rejected():
    rec = collect("http://localhost:8000", AID, [ok("urlhaus", verdict="unknown")])
    CollectionEnvelope(**rec)
    assert rec["collection_status"] == "failed"
    assert rec["error"].startswith("geçersiz hedef")
    assert rec["raw_data"] == {"indicators": [], "blacklist_matches": [],
                               "phishing_indicators": [], "malware_indicators": []}


def test_save_json(tmp_path):
    rec = collect("evil.example", AID, [ok("openphish", verdict="unknown")])
    path = save_json(rec, tmp_path)
    assert path.name == f"{rec['collection_id']}.json"
    assert json.loads(path.read_text(encoding="utf-8")) == rec


def test_build_providers_reads_keys():
    ps = build_providers(env={"URLHAUS_AUTH_KEY": "u", "VIRUSTOTAL_API_KEY": ""})
    by_name = {p.name: p for p in ps}
    assert set(by_name) == {"urlhaus", "virustotal", "alienvault_otx", "abuseipdb", "openphish"}
    assert by_name["urlhaus"].configured and not by_name["virustotal"].configured
    assert by_name["openphish"].configured
    with pytest.raises(ValueError):
        build_providers(["shodan"])


# --- komut satırı --------------------------------------------------------

def test_cli_requires_target():
    with pytest.raises(SystemExit):
        cli.parse_args([])


def test_cli_assessment_id_only_with_single_target():
    with pytest.raises(SystemExit):
        cli.parse_args(["a.example", "b.example", "--assessment-id", AID])
    with pytest.raises(SystemExit):
        cli.parse_args(["a.example", "--assessment-id", "123"])
    assert cli.parse_args(["a.example", "--assessment-id", AID]).assessment_id == AID


def test_cli_reads_file(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("# yorum\nevil.example\n\n8.8.8.8\n", encoding="utf-8")
    args = cli.parse_args(["--file", str(f), "--only", "openphish, urlhaus"])
    assert args.targets == ["evil.example", "8.8.8.8"]
    assert args.only == ["openphish", "urlhaus"]


def test_cli_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "build_providers", lambda only: [ok("openphish", verdict="unknown")])
    code = cli.main(["evil.example", "10.0.0.1", "--out", str(tmp_path)])
    files = sorted(tmp_path.glob("*.json"))
    assert len(files) == 2
    records = [json.loads(p.read_text(encoding="utf-8")) for p in files]
    assert {r["collection_status"] for r in records} == {"success", "failed"}
    assert records[0]["assessment_id"] != records[1]["assessment_id"]   # hedef başına ayrı
    assert code == 2                                                     # biri failed


@pytest.mark.parametrize("target", [
    "example.com",
    "https://example.com"
])
def test_abuseipdb_missing_key_is_skipped(target):
    providers = [
        ok("openphish", verdict="unknown"),
        AbuseIPDBProvider(api_key="")
    ]

    result = collect(target, AID, providers)

    assert result["collection_status"] == "success"
    assert result["error"] is None
    assert result["sources"] == ["openphish"]


def test_abuseipdb_missing_key_for_ip_is_error():
    providers = [
        ok("openphish", verdict="unknown"),
        AbuseIPDBProvider(api_key="")
    ]

    result = collect("8.8.8.8", AID, providers)

    assert result["collection_status"] == "partial"
    assert "abuseipdb" in result["error"]
    assert result["sources"] == ["openphish"]