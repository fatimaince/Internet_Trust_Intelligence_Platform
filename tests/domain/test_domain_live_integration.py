import os
from uuid import uuid4

import pytest

from modules.domain.collector import DomainCollector


pytestmark = pytest.mark.skipif(
    os.getenv("RUN_LIVE_TESTS") != "1",
    reason="Canlı entegrasyon testi için RUN_LIVE_TESTS=1 gerekli.",
)


def test_domain_collector_with_live_providers():
    collector = DomainCollector()
    result = collector.collect("github.com", str(uuid4()))

    envelope = result["envelope"]

    assert envelope["collection_status"] in {"success", "partial"}

    successful_sources = envelope["sources"]

    assert "rdap" in successful_sources
    assert "dns" in successful_sources
    assert "tls" in successful_sources
    assert "certificate_transparency" in successful_sources

    assert envelope["raw_data"]["rdap"]
    assert envelope["raw_data"]["dns"]
    assert envelope["raw_data"]["tls"]
