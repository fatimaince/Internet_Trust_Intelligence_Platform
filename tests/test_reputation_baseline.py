"""Reputation geçmiş referans seçimi testleri."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from modules.reputation.anomaly.config import AnomalyConfig
from modules.reputation.anomaly.snapshot import ReputationSnapshot

from modules.reputation.anomaly.baseline import (
    select_baselines,
    get_common_providers,
)


NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def make_snapshot(
    days_ago=0,
    entity="example.com",
    target_type="domain",
    status="success",
    providers=None,
    collection_id=None,
):
    """Testler için örnek snapshot oluşturur."""

    if providers is None:
        providers = {
            "virustotal": "harmless",
            "alienvault_otx": "harmless",
        }

    return ReputationSnapshot(
        assessment_id=uuid4(),
        collection_id=collection_id or uuid4(),
        entity=entity,
        target_type=target_type,
        observed_at=NOW - timedelta(days=days_ago),
        collection_status=status,
        provider_verdicts=providers,
    )


@pytest.fixture
def current():
    return make_snapshot()


def test_valid_baseline_is_selected(current):
    previous = make_snapshot(days_ago=2)

    result = select_baselines(current, [previous])

    assert result == [previous]


def test_empty_history(current):
    result = select_baselines(current, [])

    assert result == []


def test_different_entity_is_excluded(current):
    previous = make_snapshot(
        days_ago=2,
        entity="different.example",
    )

    result = select_baselines(current, [previous])

    assert result == []


def test_different_url_paths_are_excluded():
    current = make_snapshot(
        entity="https://example.com/login",
        target_type="url",
    )

    previous = make_snapshot(
        days_ago=2,
        entity="https://example.com/payment",
        target_type="url",
    )

    result = select_baselines(current, [previous])

    assert result == []


def test_domain_and_url_are_not_compared(current):
    previous = make_snapshot(
        days_ago=2,
        entity="https://example.com",
        target_type="url",
    )

    result = select_baselines(current, [previous])

    assert result == []


def test_same_collection_is_excluded(current):
    previous = make_snapshot(
        days_ago=2,
        collection_id=current.collection_id,
    )

    result = select_baselines(current, [previous])

    assert result == []


def test_current_snapshot_is_excluded(current):
    result = select_baselines(current, [current])

    assert result == []


def test_future_snapshot_is_excluded(current):
    future = make_snapshot(days_ago=-1)

    result = select_baselines(current, [future])

    assert result == []


def test_same_timestamp_is_excluded(current):
    previous = make_snapshot(days_ago=0)

    result = select_baselines(current, [previous])

    assert result == []


def test_expired_baseline_is_excluded(current):
    previous = make_snapshot(days_ago=31)

    result = select_baselines(current, [previous])

    assert result == []


def test_baseline_at_age_limit_is_accepted(current):
    previous = make_snapshot(days_ago=30)

    result = select_baselines(current, [previous])

    assert result == [previous]


def test_failed_baseline_is_excluded(current):
    previous = make_snapshot(
        days_ago=2,
        status="failed",
    )

    result = select_baselines(current, [previous])

    assert result == []


def test_failed_current_returns_no_baselines():
    current = make_snapshot(status="failed")
    previous = make_snapshot(days_ago=2)

    result = select_baselines(current, [previous])

    assert result == []


def test_partial_baseline_is_candidate(current):
    previous = make_snapshot(
        days_ago=2,
        status="partial",
    )

    result = select_baselines(current, [previous])

    assert result == [previous]


def test_baselines_are_sorted_newest_first(current):
    oldest = make_snapshot(days_ago=20)
    newest = make_snapshot(days_ago=1)
    middle = make_snapshot(days_ago=10)

    history = [oldest, newest, middle]

    result = select_baselines(current, history)

    assert result == [newest, middle, oldest]


def test_history_limit_is_respected(current):
    history = [
        make_snapshot(days_ago=day)
        for day in range(1, 11)
    ]

    result = select_baselines(current, history)

    assert len(result) == 5
    assert result == history[:5]


def test_custom_history_limit(current):
    config = AnomalyConfig(history_limit=2)

    history = [
        make_snapshot(days_ago=day)
        for day in range(1, 6)
    ]

    result = select_baselines(
        current,
        history,
        config=config,
    )

    assert len(result) == 2


def test_custom_baseline_age(current):
    config = AnomalyConfig(max_baseline_age_days=7)

    recent = make_snapshot(days_ago=5)
    old = make_snapshot(days_ago=10)

    result = select_baselines(
        current,
        [old, recent],
        config=config,
    )

    assert result == [recent]


def test_duplicate_baselines_are_removed(current):
    previous = make_snapshot(days_ago=2)

    result = select_baselines(
        current,
        [previous, previous],
    )

    assert result == [previous]


def test_history_limit_applied_after_filtering(current):
    config = AnomalyConfig(history_limit=1)

    failed = make_snapshot(
        days_ago=1,
        status="failed",
    )

    valid = make_snapshot(days_ago=3)

    result = select_baselines(
        current,
        [failed, valid],
        config=config,
    )

    assert result == [valid]


def test_original_history_is_not_modified(current):
    history = [
        make_snapshot(days_ago=10),
        make_snapshot(days_ago=2),
    ]

    original = list(history)

    select_baselines(current, history)

    assert history == original


def test_common_providers():
    current = make_snapshot(
        providers={
            "virustotal": "malicious",
            "openphish": "malicious",
        },
    )

    previous = make_snapshot(
        days_ago=2,
        providers={
            "virustotal": "harmless",
            "alienvault_otx": "harmless",
        },
    )

    result = get_common_providers(current, previous)

    assert result == {"virustotal"}


def test_unknown_providers_are_excluded():
    current = make_snapshot(
        providers={
            "virustotal": "malicious",
            "openphish": "unknown",
        },
    )

    previous = make_snapshot(
        days_ago=2,
        providers={
            "virustotal": "harmless",
            "openphish": "malicious",
        },
    )

    result = get_common_providers(current, previous)

    assert result == {"virustotal"}


def test_no_common_providers():
    current = make_snapshot(
        providers={
            "virustotal": "malicious",
        },
    )

    previous = make_snapshot(
        days_ago=2,
        providers={
            "openphish": "harmless",
        },
    )

    result = get_common_providers(current, previous)

    assert result == set()