"""Reputation anomali yapılandırması birim testleri."""

import pytest
from pydantic import ValidationError

from modules.reputation.anomaly.config import AnomalyConfig


def test_default_baseline_age():
    config = AnomalyConfig()

    assert config.max_baseline_age_days == 30


def test_default_history_limit():
    config = AnomalyConfig()

    assert config.history_limit == 5


def test_default_common_providers():
    config = AnomalyConfig()

    assert config.min_common_providers == 2


def test_default_malicious_ratio_spike():
    config = AnomalyConfig()

    assert config.malicious_ratio_spike == 0.50


def test_custom_configuration():
    config = AnomalyConfig(
        max_baseline_age_days=15,
        history_limit=10,
        min_common_providers=3,
        malicious_ratio_spike=0.40,
    )

    assert config.max_baseline_age_days == 15
    assert config.history_limit == 10
    assert config.min_common_providers == 3
    assert config.malicious_ratio_spike == 0.40


@pytest.mark.parametrize("value", [0, -1, -30])
def test_invalid_baseline_age(value):
    with pytest.raises(ValidationError):
        AnomalyConfig(max_baseline_age_days=value)


@pytest.mark.parametrize("value", [0, -1])
def test_invalid_history_limit(value):
    with pytest.raises(ValidationError):
        AnomalyConfig(history_limit=value)


@pytest.mark.parametrize("value", [0, -1])
def test_invalid_common_providers(value):
    with pytest.raises(ValidationError):
        AnomalyConfig(min_common_providers=value)


@pytest.mark.parametrize("value", [-0.5, 0.0, 1.1, 2.0])
def test_invalid_ratio_spike(value):
    with pytest.raises(ValidationError):
        AnomalyConfig(malicious_ratio_spike=value)


def test_maximum_ratio_spike():
    config = AnomalyConfig(malicious_ratio_spike=1.0)

    assert config.malicious_ratio_spike == 1.0


def test_configuration_is_immutable():
    config = AnomalyConfig()

    with pytest.raises(ValidationError):
        config.history_limit = 20


def test_unknown_configuration_field():
    with pytest.raises(ValidationError):
        AnomalyConfig(unknown_parameter=10)


def test_boolean_history_limit_is_rejected():
    with pytest.raises(ValidationError):
        AnomalyConfig(history_limit=True)