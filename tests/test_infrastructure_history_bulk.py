from datetime import datetime, timedelta, timezone

from app.services.infrastructure_history import load_history
from tests.fakes import FakeClient


def test_history_loads_features_ips_and_asns_as_batched_sets():
    now = datetime.now(timezone.utc)
    older_id = "analysis-older"
    newer_id = "analysis-newer"
    older_ip_id = "ip-row-older"
    newer_ip_id = "ip-row-newer"

    client = FakeClient([
        "analyses",
        "infrastructure_features",
        "ip_addresses",
        "asn_records",
    ])
    client.store["analyses"].extend([
        {
            "id": newer_id,
            "domain": "example.com",
            "module": "infrastructure",
            "status": "completed",
            "created_at": now.isoformat(),
        },
        {
            "id": older_id,
            "domain": "example.com",
            "module": "infrastructure",
            "status": "completed",
            "created_at": (now - timedelta(days=1)).isoformat(),
        },
    ])
    client.store["infrastructure_features"].extend([
        {
            "analysis_id": newer_id,
            "features": {
                "dns_status": "resolved",
                "observed_at": now.isoformat(),
            },
        },
        {
            "analysis_id": older_id,
            "features": {
                "dns_status": "resolved",
                "observed_at": (now - timedelta(days=1)).isoformat(),
            },
        },
    ])
    client.store["ip_addresses"].extend([
        {
            "id": newer_ip_id,
            "analysis_id": newer_id,
            "ip_address": "203.0.113.20",
            "address_category": "documentation",
            "ttl": 300,
        },
        {
            "id": older_ip_id,
            "analysis_id": older_id,
            "ip_address": "203.0.113.10",
            "address_category": "documentation",
            "ttl": 600,
        },
    ])
    client.store["asn_records"].extend([
        {
            "analysis_id": newer_id,
            "ip_address_id": newer_ip_id,
            "lookup_status": "ok",
            "asn": 64501,
            "origin_asns": [64501],
            "bgp_prefix": "203.0.113.0/24",
            "registry": "arin",
        },
        {
            "analysis_id": older_id,
            "ip_address_id": older_ip_id,
            "lookup_status": "ok",
            "asn": 64500,
            "origin_asns": [64500],
            "bgp_prefix": "203.0.113.0/24",
            "registry": "arin",
        },
    ])

    snapshots = load_history(client, "example.com", limit=5)

    assert [item.analysis_id for item in snapshots] == [newer_id, older_id]
    assert snapshots[0].ips == frozenset({"203.0.113.20"})
    assert snapshots[0].asns == frozenset({64501})
    assert snapshots[0].ttl_min == 300
    assert snapshots[1].ips == frozenset({"203.0.113.10"})
    assert snapshots[1].asns == frozenset({64500})


def test_history_excludes_unresolved_and_current_analysis():
    now = datetime.now(timezone.utc)
    client = FakeClient([
        "analyses",
        "infrastructure_features",
        "ip_addresses",
        "asn_records",
    ])
    client.store["analyses"].extend([
        {
            "id": "current",
            "domain": "example.com",
            "module": "infrastructure",
            "status": "completed",
            "created_at": now.isoformat(),
        },
        {
            "id": "unresolved",
            "domain": "example.com",
            "module": "infrastructure",
            "status": "completed",
            "created_at": (now - timedelta(hours=1)).isoformat(),
        },
    ])
    client.store["infrastructure_features"].extend([
        {"analysis_id": "current", "features": {"dns_status": "resolved", "observed_at": now.isoformat()}},
        {"analysis_id": "unresolved", "features": {"dns_status": "error", "observed_at": now.isoformat()}},
    ])

    assert load_history(client, "example.com", exclude_analysis_id="current") == []
