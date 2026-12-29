import json
from dataclasses import asdict
from datetime import datetime, timedelta, timezone

from app.database.collection_store import persist_collection
from app.database.feature_store import save_features
from app.database.repositories import AnalysisRepository, EvidenceSourceRepository
from modules.infrastructure.analyzers.config import AnalyzerConfig
from modules.infrastructure.analyzers.engine import analyze
from modules.infrastructure.analyzers.findings import severity_rank
from modules.infrastructure.anomaly.detector import ANOMALY_RULES, detect_anomalies
from app.services.infrastructure_history import load_history
from modules.infrastructure.anomaly.snapshot import jaccard, snapshot_from_cleaned
from modules.infrastructure.features.extractor import extract_features
from modules.infrastructure.models import CleanAsn, CleanedCollection, CleanIP, DataQuality
from tests.fakes import FakeClient

NOW = datetime(2026, 12, 12, 12, tzinfo=timezone.utc)


def ip(addr, cat="global", ttl=300):
    v = 6 if ":" in addr else 4
    return CleanIP(addr, v, "AAAA" if v == 6 else "A", ttl, cat)


def ok(addr, asn=13335, **kw):
    base = dict(asn=asn, origin_asns=[asn], asn_class="public", bgp_prefix="1.0.0.0/8" if ":" not in addr else "2606::/16",
                country_code="US", registry="arin", allocated_on="2014-03-28", as_name="X")
    base.update(kw)
    return CleanAsn(addr, "ok", NOW, **base)


def snap_cleaned(ips_asns, hours_ago=24, status="resolved", ttl=300, cats=None, domain="example.com"):
    """ips_asns: {ip: asn}"""
    at = NOW - timedelta(hours=hours_ago)
    ips = [ip(a, (cats or {}).get(a, "global"), ttl) for a in ips_asns]
    asns = [CleanAsn(a, "ok", at, asn=n, origin_asns=[n], asn_class="public", bgp_prefix="1.0.0.0/8", registry="arin")
            for a, n in ips_asns.items()]
    return CleanedCollection(domain, at, status, ips, asns, quality=DataQuality())


def cur(ips_asns, **kw):
    return snap_cleaned(ips_asns, hours_ago=0, **kw)


def hist(*cleaneds):
    return [snapshot_from_cleaned(c, f"A{i}") for i, c in enumerate(cleaneds)]


def det(current, history, config=None):
    return detect_anomalies(current, history, config)


def codes(fs):
    return [f.code for f in fs]


def test_no_baseline_when_history_empty_or_stale():
    f = det(cur({"1.1.1.1": 13335}), [])
    assert codes(f) == ["NO_BASELINE"] and f[0].is_anomaly is False and f[0].severity == "info"
    old = hist(snap_cleaned({"1.1.1.1": 13335}, hours_ago=24 * 120))
    f = det(cur({"8.8.8.8": 15169}), old)
    assert codes(f) == ["NO_BASELINE"] and "120 gün" in f[0].rationale          # eski baseline ile anomali iddia edilmez


def test_identical_snapshot_no_findings():
    base = {"1.1.1.1": 13335, "1.0.0.1": 13335}
    assert det(cur(base), hist(snap_cleaned(base))) == []


def test_ip_rotation_same_asn_is_not_anomaly():
    f = det(cur({"1.1.1.2": 13335}), hist(snap_cleaned({"1.1.1.1": 13335})))
    assert codes(f) == ["IP_ROTATION_SAME_NETWORK"] and f[0].is_anomaly is False and f[0].category == "characteristic"


def test_asn_replaced_low_with_context_and_baseline_info():
    f = det(cur({"8.8.8.8": 15169}), hist(snap_cleaned({"1.1.1.1": 13335}, hours_ago=6)))
    a = next(x for x in f if x.code == "ASN_SET_REPLACED")
    assert a.severity == "low" and a.is_anomaly and a.category == "anomaly"
    assert a.details["baseline_asns"] == [13335] and a.details["current_asns"] == [15169]
    assert a.details["baseline_analysis_id"] == "A0" and a.details["elapsed_hours"] == 6.0
    assert "kötü niyet kanıtı değildir" in a.rationale and "6 saat" in a.rationale


def test_asn_partially_changed_info():
    f = det(cur({"1.1.1.1": 13335, "8.8.8.8": 15169}), hist(snap_cleaned({"1.1.1.1": 13335})))
    a = next(x for x in f if x.code == "ASN_SET_CHANGED")
    assert a.severity == "info" and a.details == {**a.details, "added": [15169], "removed": []}
    assert "ASN_SET_REPLACED" not in codes(f)


def test_ip_asn_mapping_changed_low():
    f = det(cur({"1.1.1.1": 64500, "1.0.0.1": 13335}), hist(snap_cleaned({"1.1.1.1": 13335, "1.0.0.1": 13335})))
    m = next(x for x in f if x.code == "IP_ASN_MAPPING_CHANGED")
    assert m.severity == "low" and m.affected == ["1.1.1.1"]
    assert m.details["1.1.1.1"] == {"baseline_asn": 13335, "current_asn": 64500}


def test_ip_count_change_and_thresholds():
    base = {f"1.1.1.{i}": 13335 for i in range(1, 3)}
    now = {f"1.1.1.{i}": 13335 for i in range(1, 11)}
    f = det(cur(now), hist(snap_cleaned(base)))
    assert "IP_COUNT_CHANGE_LARGE" in codes(f)
    assert "IP_COUNT_CHANGE_LARGE" not in codes(det(cur(now), hist(snap_cleaned(base)), AnalyzerConfig(ip_count_change_factor=6)))
    small = det(cur({"1.1.1.1": 13335, "1.1.1.2": 13335, "1.1.1.3": 13335}), hist(snap_cleaned({"1.1.1.1": 13335})))
    assert "IP_COUNT_CHANGE_LARGE" not in codes(small)             # 3x < 4x ve fark < 4


def test_ip_family_changed():
    f = det(cur({"1.1.1.1": 13335}), hist(snap_cleaned({"1.1.1.1": 13335, "2606:4700::1111": 13335})))
    assert "IP_FAMILY_CHANGED" in codes(f)
    g = det(cur({"1.1.1.1": 13335, "2606:4700::1111": 13335}), hist(snap_cleaned({"1.1.1.1": 13335, "2606:4700::1111": 13335})))
    assert "IP_FAMILY_CHANGED" not in codes(g)


def test_ttl_sharply_reduced():
    f = det(cur({"1.1.1.1": 13335}, ttl=30), hist(snap_cleaned({"1.1.1.1": 13335}, ttl=3600)))
    assert "TTL_SHARPLY_REDUCED" in codes(f)
    assert "TTL_SHARPLY_REDUCED" not in codes(det(cur({"1.1.1.1": 13335}, ttl=300), hist(snap_cleaned({"1.1.1.1": 13335}, ttl=3600))))
    assert "TTL_SHARPLY_REDUCED" not in codes(det(cur({"1.1.1.1": 13335}, ttl=30), hist(snap_cleaned({"1.1.1.1": 13335}, ttl=600))))


def test_non_global_newly_appeared():
    f = det(cur({"10.0.0.5": 13335}, cats={"10.0.0.5": "private"}), hist(snap_cleaned({"1.1.1.1": 13335})))
    n = next(x for x in f if x.code == "NON_GLOBAL_IP_NEWLY_APPEARED")
    assert n.severity == "low" and "sinkhole" in n.rationale and n.affected == ["10.0.0.5"]
    # baseline'da da varsa "yeni" değildir
    g = det(cur({"10.0.0.5": 13335}, cats={"10.0.0.5": "private"}),
            hist(snap_cleaned({"10.0.0.5": 13335}, cats={"10.0.0.5": "private"})))
    assert "NON_GLOBAL_IP_NEWLY_APPEARED" not in codes(g)


def test_domain_no_longer_resolves_info_only_and_dns_error_no_anomaly():
    base = hist(snap_cleaned({"1.1.1.1": 13335}))
    nx = det(CleanedCollection("example.com", NOW, "nxdomain", [], []), base)
    assert codes(nx) == ["DOMAIN_NO_LONGER_RESOLVES"] and nx[0].severity == "info"
    err = det(CleanedCollection("example.com", NOW, "error", [], []), base)
    assert err == []                                              # veri yok -> yapay değişim üretilmez


def _flux_history(n=4, ttl=60):
    out = []
    for i in range(n):
        ips = {f"10{i}.0.{j}.1": 64500 + (i * 3 + j) % 6 for j in range(3)}
        out.append(snap_cleaned(ips, hours_ago=(n - i) * 12, ttl=ttl, cats={k: "global" for k in ips}))
    return out


def test_fast_flux_like_positive_and_negatives():
    hs = _flux_history()
    now = {f"200.0.{j}.1": 64510 + j for j in range(3)}
    f = det(cur(now, ttl=60), hist(*hs))
    ff = next(x for x in f if x.code == "FAST_FLUX_LIKE_PATTERN")
    assert ff.severity == "low" and ff.is_anomaly and "CDN" in ff.rationale and "kanıtı değildir" in ff.rationale
    assert ff.details["snapshots"] == 5 and ff.details["distinct_ips"] == 15
    # yeterli gözlem yok
    assert "FAST_FLUX_LIKE_PATTERN" not in codes(det(cur(now, ttl=60), hist(*hs[-1:])))
    # TTL uzun
    assert "FAST_FLUX_LIKE_PATTERN" not in codes(det(cur(now, ttl=3600), hist(*hs)))
    # IP'ler istikrarlı (yüksek benzerlik)
    stable = [snap_cleaned({f"1.1.1.{j}": 64500 + j for j in range(1, 4)}, hours_ago=(4 - i) * 12, ttl=60) for i in range(4)]
    assert "FAST_FLUX_LIKE_PATTERN" not in codes(det(cur({f"1.1.1.{j}": 64500 + j for j in range(1, 4)}, ttl=60), hist(*stable)))


def test_anomaly_rules_never_exceed_low_and_are_documented():
    assert all(severity_rank(r.severity) <= severity_rank("low") for r in ANOMALY_RULES)
    assert len({r.code for r in ANOMALY_RULES}) == len(ANOMALY_RULES)
    assert all(r.title and r.description and r.category in ("anomaly", "characteristic") for r in ANOMALY_RULES)
    assert all(r.is_anomaly == (r.category == "anomaly") for r in ANOMALY_RULES)
    # gerekçelerde saldırı iddiası yok
    cases = [det(cur({"8.8.8.8": 15169}), hist(snap_cleaned({"1.1.1.1": 13335}))),
             det(cur({"10.0.0.5": 13335}, cats={"10.0.0.5": "private"}), hist(snap_cleaned({"1.1.1.1": 13335})))]
    for fs in cases:
        for f in fs:
            assert f.rationale and f.basis and f.entity == "example.com"
            assert not any(w in f.rationale.lower() for w in ("saldırı gerçekleş", "ele geçirildi", "kesinlikle"))


def test_engine_history_semantics():
    c = cur({"1.1.1.1": 13335})
    feats = extract_features(c)
    none = analyze(c, feats)                                      # anomali adımı istenmedi
    assert "NO_BASELINE" not in [f.code for f in none.findings] and "NO_BASELINE" not in none.rules_evaluated
    empty = analyze(c, feats, history=[])
    assert "NO_BASELINE" in [f.code for f in empty.findings] and "NO_BASELINE" in empty.rules_evaluated
    full = analyze(cur({"8.8.8.8": 15169}), history=hist(snap_cleaned({"1.1.1.1": 13335})))
    assert {"ASN_SET_REPLACED", "INFRA_PROFILE"} <= {f.code for f in full.findings}
    assert full.rules_version == "1.1" and set(r.code for r in ANOMALY_RULES) <= set(full.rules_evaluated)
    sevs = [severity_rank(f.severity) for f in full.findings]
    assert sevs == sorted(sevs, reverse=True)                     # önce yüksek severity
    json.dumps(asdict(full), default=str)


def test_snapshot_and_jaccard():
    s = snapshot_from_cleaned(snap_cleaned({"1.1.1.1": 13335, "2606:4700::1111": 13335}, ttl=120))
    assert s.has_ipv4 and s.has_ipv6 and s.asns == {13335} and (s.ttl_min, s.ttl_max) == (120, 120)
    assert jaccard({"a", "b"}, {"b", "c"}) == 1 / 3 and jaccard(set(), set()) == 1.0


TABLES = ["evidence_sources", "ip_addresses", "asn_records", "collection_errors", "analyses", "infrastructure_features"]


def _persist(c, cleaned, created_at, status="completed"):
    a = AnalysisRepository(c).create(cleaned.domain)
    persist_collection(c, a["id"], cleaned)
    save_features(c, a["id"], extract_features(cleaned))
    AnalysisRepository(c).update(a["id"], status=status)
    next(r for r in c.store["analyses"] if r["id"] == a["id"])["created_at"] = created_at
    return a["id"]


def test_load_history_roundtrip_from_database_rows():
    c = FakeClient(TABLES)
    src = EvidenceSourceRepository(c); src.register("dns", "DNS"); src.register("team_cymru_dns", "Cymru")
    older = snap_cleaned({"1.1.1.1": 13335, "2606:4700::1111": 13335}, hours_ago=72, ttl=120)
    newer = snap_cleaned({"1.0.0.1": 13335}, hours_ago=24)
    failed = snap_cleaned({}, hours_ago=12, status="error")
    other = snap_cleaned({"9.9.9.9": 19281}, hours_ago=10, domain="other.com")
    id_old = _persist(c, older, "2026-12-09T12:00:00+00:00")
    id_new = _persist(c, newer, "2026-12-11T12:00:00+00:00")
    _persist(c, failed, "2026-12-11T23:00:00+00:00")                        # DNS hatası: baseline olamaz
    _persist(c, other, "2026-12-12T02:00:00+00:00")                         # başka domain
    id_run = _persist(c, snap_cleaned({"1.1.1.9": 1}, hours_ago=1), "2026-12-12T11:00:00+00:00", status="running")  # tamamlanmadı
    h = load_history(c, "example.com")
    assert [s.analysis_id for s in h] == [id_new, id_old] and id_run not in [s.analysis_id for s in h]
    want = snapshot_from_cleaned(older)
    got = next(s for s in h if s.analysis_id == id_old)
    assert (got.ips, got.asns, got.ip_asn, got.prefixes, got.registries, got.ttl_min, got.ttl_max) == (
        want.ips, want.asns, want.ip_asn, want.prefixes, want.registries, want.ttl_min, want.ttl_max)
    assert got.observed_at == older.collected_at and got.categories == want.categories
    assert [s.analysis_id for s in load_history(c, "example.com", exclude_analysis_id=id_new)] == [id_old]
    assert len(load_history(c, "example.com", limit=1)) == 1
    assert load_history(c, "yok.example") == []


def test_asn_lists_are_human_readable_not_python_lists():
    f = det(cur({"8.8.8.8": 15169}), hist(snap_cleaned({"1.1.1.1": 13335})))
    r = next(x for x in f if x.code == "ASN_SET_REPLACED").rationale
    assert "AS13335" in r and "AS15169" in r and "[" not in r and "]" not in r
    g = det(cur({"1.1.1.1": 13335, "8.8.8.8": 15169}), hist(snap_cleaned({"1.1.1.1": 13335})))
    c = next(x for x in g if x.code == "ASN_SET_CHANGED").rationale
    assert "eklenen: AS15169" in c and "çıkan: —" in c and "[" not in c
