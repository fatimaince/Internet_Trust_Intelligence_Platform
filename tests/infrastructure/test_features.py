import dataclasses
import json
import random
from datetime import date, datetime, timezone

from app.database.feature_store import save_features
from app.database.repositories import AnalysisRepository, FeatureRepository
from modules.infrastructure.cleaners.pipeline import clean_collection
from modules.infrastructure.features.extractor import extract_features
from modules.infrastructure.features.schema import (
    FEATURE_SCHEMA_VERSION, AsnFeatures, ConsistencyFeatures, InfrastructureFeatures, IpFeatures, NetworkFeatures,
    feature_definitions,
)
from modules.infrastructure.models import (
    AsnInfo, CleanAsn, CleanedCollection, CleanIP, CollectionIssue, CollectionResult, DataQuality, ResolvedIP,
)
from tests.fakes import FakeClient

AT = datetime(2026, 12, 12, 10, tzinfo=timezone.utc)
TODAY = date(2026, 12, 12)


def _scenario(shuffle_seed=None):
    ips = [CleanIP("104.16.132.229", 4, "A", 300, "global"), CleanIP("104.16.133.229", 4, "A", 300, "global"),
           CleanIP("10.0.0.5", 4, "A", 60, "private"),
           CleanIP("2606:4700::6810:84e5", 6, "AAAA", 300, "global"),
           CleanIP("2606:4700::6810:85e5", 6, "AAAA", 300, "global")]

    def ok(ip, prefix, alloc):
        return CleanAsn(ip, "ok", AT, asn=13335, origin_asns=[13335], asn_class="public", bgp_prefix=prefix,
                        country_code="US", registry="arin", allocated_on=alloc, as_name="CLOUDFLARENET")
    asns = [ok("104.16.132.229", "104.16.128.0/20", "2014-03-28"), ok("104.16.133.229", "104.16.128.0/20", "2014-03-28"),
            CleanAsn("10.0.0.5", "not_found", AT, missing_fields=["asn"], error_message="skip"),
            ok("2606:4700::6810:84e5", "2606:4700::/32", "2017-02-01"),
            CleanAsn("2606:4700::6810:85e5", "error", AT, missing_fields=["asn"], error_message="timeout")]
    if shuffle_seed is not None:
        r = random.Random(shuffle_seed); r.shuffle(ips); r.shuffle(asns)
    return CleanedCollection("example.com", AT, "resolved", ips, asns, issues=[
        CollectionIssue("collection", "2606:4700::6810:85e5", "asn_lookup_error", "timeout")],
        quality=DataQuality(ips_received=6, ips_valid=5, ips_invalid=0, duplicates_removed=1))


def test_ip_features():
    f = extract_features(_scenario()).ip
    assert (f.count_total, f.count_v4, f.count_v6) == (5, 3, 2)
    assert f.is_dual_stack and f.has_ipv4 and f.has_ipv6
    assert (f.count_global, f.count_non_global, f.non_global_ratio) == (4, 1, 0.2)
    assert f.category_counts == {"global": 4, "private": 1}
    assert (f.ttl_known_count, f.ttl_min, f.ttl_max, f.ttl_mean, f.ttl_distinct_count) == (5, 60, 300, 252.0, 2)
    assert (f.unique_slash24_count, f.unique_slash64_count) == (3, 1)


def test_asn_features():
    f = extract_features(_scenario()).asn
    assert (f.lookup_ok_count, f.lookup_not_found_count, f.lookup_error_count) == (3, 1, 1)
    assert f.lookup_global_ok_ratio == 0.75                      # 4 global IP'nin 3'ü başarılı
    assert (f.unique_asn_count, f.unique_prefix_count, f.primary_asn) == (1, 2, 13335)
    assert f.asn_ip_counts == {"13335": 3} and f.asn_class_counts == {"public": 3} and not f.has_non_public_asn
    assert (f.registries, f.registry_country_codes, f.as_names) == (["arin"], ["US"], ["CLOUDFLARENET"])
    assert f.prefix_allocation_age_days_max == (TODAY - date(2014, 3, 28)).days
    assert f.prefix_allocation_age_days_min == (TODAY - date(2017, 2, 1)).days
    assert (f.prefix_v4_len_min, f.prefix_v4_len_max, f.prefix_v6_len_min, f.prefix_v6_len_max) == (20, 20, 32, 32)
    assert f.multi_origin_ip_count == 0


def test_network_features():
    f = extract_features(_scenario()).network
    assert (f.single_asn, f.spans_multiple_asns, f.single_prefix, f.spans_multiple_registries) == (True, False, False, False)
    assert f.ips_per_prefix_max == 2 and f.asn_diversity_ratio == 0.3333


def test_consistency_features():
    f = extract_features(_scenario()).consistency
    assert f.dns_resolved and f.asn_records_missing_fields_count == 2 and f.missing_field_ratio == 0.4
    assert f.missing_field_counts == {"asn": 2} and f.asn_missing_record_count == 0 and f.all_ips_have_asn_record is True
    assert (f.invalid_ip_count, f.duplicates_removed_count) == (0, 1)
    assert (f.collection_issue_count, f.cleaning_issue_count) == (1, 0) and f.issue_counts == {"asn_lookup_error": 1}


def test_deterministic_regardless_of_input_order():
    base = extract_features(_scenario()).to_dict()
    for seed in range(5):
        assert extract_features(_scenario(seed)).to_dict() == base


def test_empty_result_gives_none_not_zero_for_uncomputable():
    r = clean_collection(CollectionResult("yok.example", AT, "nxdomain"), today=TODAY)
    f = extract_features(r)
    assert f.dns_status == "nxdomain" and f.ip.count_total == 0
    assert f.ip.non_global_ratio is None and f.ip.ttl_mean is None and f.asn.lookup_global_ok_ratio is None
    assert f.asn.primary_asn is None and f.network.single_asn is None and f.network.asn_diversity_ratio is None
    assert f.consistency.missing_field_ratio is None and f.consistency.all_ips_have_asn_record is None
    assert f.consistency.dns_resolved is False


def test_all_lookups_failed_is_zero_ratio_not_none_and_no_risk_assumption():
    raw = CollectionResult("a.com", AT, "resolved", ips=[ResolvedIP("8.8.8.8", 4, "A", 60)],
                           asns=[AsnInfo("8.8.8.8", "error", AT, error_message="timeout")])
    f = extract_features(clean_collection(raw, today=TODAY))
    assert f.asn.lookup_global_ok_ratio == 0.0 and f.asn.lookup_error_count == 1
    assert f.network.single_asn is None                      # veri yok -> bilinmiyor


def test_multi_origin_private_asn_and_future_flags():
    ips = [CleanIP("1.1.1.1", 4, "A", None, "global")]
    asns = [CleanAsn("1.1.1.1", "ok", AT, asn=64512, origin_asns=[64512, 13335], asn_class="private",
                     bgp_prefix="1.1.1.0/24", country_code="AU", registry="apnic", allocated_on=None,
                     as_name=None, flags=["multiple_origin_asns", "asn_private", "ip_outside_prefix"],
                     missing_fields=["as_name", "allocated_on"])]
    c = CleanedCollection("x.com", AT, "resolved", ips, asns)
    f = extract_features(c)
    assert f.asn.multi_origin_ip_count == 1 and f.asn.has_non_public_asn and f.asn.unique_asn_count == 2
    assert f.network.single_asn is False and f.network.spans_multiple_asns is True
    assert f.consistency.ip_outside_prefix_count == 1 and f.ip.ttl_known_count == 0 and f.ip.ttl_min is None
    assert f.asn.prefix_allocation_age_days_min is None


def test_future_allocation_excluded_from_age():
    ips = [CleanIP("1.1.1.1", 4, "A", 1, "global")]
    asns = [CleanAsn("1.1.1.1", "ok", AT, asn=1, origin_asns=[1], asn_class="public", bgp_prefix="1.1.1.0/24",
                     allocated_on="2030-01-01", flags=["allocation_in_future"])]
    f = extract_features(CleanedCollection("x.com", AT, "resolved", ips, asns))
    assert f.asn.prefix_allocation_age_days_min is None and f.consistency.allocation_in_future_count == 1


def test_to_dict_is_json_serializable_and_versioned():
    d = extract_features(_scenario()).to_dict()
    json.dumps(d)
    assert d["schema_version"] == FEATURE_SCHEMA_VERSION and set(d) >= {"ip", "asn", "network", "consistency"}


def test_definitions_cover_every_field_and_have_descriptions():
    names = {d["name"] for d in feature_definitions()}
    expected = set()
    for group, cls in (("ip", IpFeatures), ("asn", AsnFeatures), ("network", NetworkFeatures),
                       ("consistency", ConsistencyFeatures)):
        expected |= {f"{group}.{f.name}" for f in dataclasses.fields(cls)}
    assert names == expected
    assert all(d["description"] for d in feature_definitions())
    d = extract_features(_scenario()).to_dict()
    for g in ("ip", "asn", "network", "consistency"):
        assert set(d[g]) == {n.split(".", 1)[1] for n in names if n.startswith(g + ".")}


def test_no_provider_type_or_risk_fields_in_schema():
    banned = ("risk", "score", "hosting", "cdn", "malicious", "geo", "country_code_of_ip")
    for d in feature_definitions():
        assert not any(b in d["name"] for b in banned), d["name"]


def test_save_features_upsert():
    c = FakeClient(["infrastructure_features", "analyses"])
    a = AnalysisRepository(c).create("example.com")
    feats = extract_features(_scenario())
    save_features(c, a["id"], feats)
    feats.ip.count_total = 99
    save_features(c, a["id"], feats)                         # tekrar: üzerine yazar
    rows = c.store["infrastructure_features"]
    assert len(rows) == 1 and rows[0]["schema_version"] == FEATURE_SCHEMA_VERSION
    assert FeatureRepository(c).get(a["id"])["features"]["ip"]["count_total"] == 99
