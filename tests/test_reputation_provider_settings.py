"""Canlı sunucu, backend/.env içindeki sağlayıcı anahtarlarını kullanmalıdır."""

import os

import pytest

from app.core import config
from app.services import reputation_analysis as service
from modules.reputation import collector

KEYS = {
    "URLHAUS_AUTH_KEY": "urlhaus",
    "VIRUSTOTAL_API_KEY": "virustotal",
    "OTX_API_KEY": "alienvault_otx",
    "ABUSEIPDB_API_KEY": "abuseipdb",
}


@pytest.fixture
def env_file(monkeypatch, tmp_path):
    """Gerçek .env ve ortam değişkenleri yerine yalnızca sentetik dosya."""
    for name in KEYS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    config.get_settings.cache_clear()
    yield tmp_path / ".env"
    config.get_settings.cache_clear()


def configured(providers):
    return {provider.name for provider in providers if provider.configured}


def test_server_uses_provider_keys_from_the_env_file(env_file):
    env_file.write_text("".join(f"{name}=synthetic-{name}\n" for name in KEYS), encoding="utf-8")
    assert configured(service.build_providers()) == {*KEYS.values(), "openphish"}
    # Anahtarlar tüm sürece yayılmaz.
    assert not set(KEYS) & set(os.environ)


def test_environment_variable_wins_over_the_env_file(env_file, monkeypatch):
    env_file.write_text("VIRUSTOTAL_API_KEY=from-file\n", encoding="utf-8")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "from-environment")
    provider, = collector.build_providers(["virustotal"])
    assert provider.api_key == "from-environment"


def test_missing_keys_leave_only_the_open_source_configured(env_file):
    assert configured(collector.build_providers()) == {"openphish"}


def test_explicit_environment_is_not_mixed_with_the_env_file(env_file):
    env_file.write_text("VIRUSTOTAL_API_KEY=from-file\n", encoding="utf-8")
    assert configured(collector.build_providers(env={})) == {"openphish"}


def test_settings_do_not_print_provider_keys(env_file):
    env_file.write_text("".join(f"{name}=synthetic-secret\n" for name in KEYS), encoding="utf-8")
    assert "synthetic-secret" not in repr(config.get_settings())
