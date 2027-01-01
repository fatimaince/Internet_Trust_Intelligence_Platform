
"""RDAP sağlayıcısının testleri."""

import pytest
from requests.exceptions import HTTPError, JSONDecodeError

from modules.domain.providers.rdap import (
    BOOTSTRAP_CACHE_TTL,
    RDAPProvider,
)


BOOTSTRAP = {
    "services": [
        [["com"], ["https://rdap.example.test"]]
    ]
}

RDAP_DATA = {
    "ldhName": "example.com",
    "events": [
        {
            "eventAction": "registration",
            "eventDate": "2020-01-01T00:00:00Z",
        },
        {
            "eventAction": "expiration",
            "eventDate": "2030-01-01T00:00:00Z",
        },
    ],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [["fn", {}, "text", "Example Registrar"]],
            ],
        }
    ],
}


class FakeResponse:
    """HTTP yanıtını taklit eder."""

    def __init__(
        self,
        data=None,
        status_code=200,
        url="https://rdap.example.test",
        json_error=None,
    ):
        self.data = data
        self.status_code = status_code
        self.url = url
        self.json_error = json_error

    def json(self):
        if self.json_error:
            raise self.json_error
        return self.data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise HTTPError(f"HTTP {self.status_code}")


class FakeSession:
    """HTTP oturumunu taklit eder."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.headers = {}
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if not self.responses:
            raise AssertionError("Beklenmeyen HTTP isteği.")
        return self.responses.pop(0)


def create_provider(responses):
    """Sahte HTTP oturumuyla sağlayıcı oluşturur."""
    session = FakeSession(responses)
    return RDAPProvider(session=session), session

@pytest.fixture(autouse=True)
def mock_registered_domain(monkeypatch):
    """Testlerde domain ayrıştırma işlemini izole eder."""
    monkeypatch.setattr(
        "modules.domain.providers.rdap.get_registered_domain",
        lambda domain: domain,
    )

def test_successful_collection_and_subdomain(monkeypatch):
    """Başarılı toplama ve alt domain dönüşümü kontrol edilir."""
    monkeypatch.setattr(
        "modules.domain.providers.rdap.get_registered_domain",
        lambda domain: "example.com",
    )

    provider, session = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse(RDAP_DATA),
    ])

    result = provider.collect("www.example.com")

    assert result.success is True
    assert result.data["registrar"] == "Example Registrar"
    assert result.data["registration_date"] == "2020-01-01T00:00:00Z"
    assert result.data["domain_age_days"] is not None
    assert session.calls[-1][0].endswith("/domain/example.com")


def test_bootstrap_cache(monkeypatch):
    """Bootstrap önbelleği süresi dolana kadar kullanılmalıdır."""
    provider, session = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse(RDAP_DATA),
        FakeResponse(RDAP_DATA),
        FakeResponse(BOOTSTRAP),
        FakeResponse(RDAP_DATA),
    ])

    monkeypatch.setattr(
        "modules.domain.providers.rdap.time.monotonic",
        lambda: 100,
    )

    assert provider.collect("example.com").success is True
    assert provider.collect("example.com").success is True
    assert len(session.calls) == 3

    monkeypatch.setattr(
        "modules.domain.providers.rdap.time.monotonic",
        lambda: 100 + BOOTSTRAP_CACHE_TTL + 1,
    )

    assert provider.collect("example.com").success is True
    assert len(session.calls) == 5


@pytest.mark.parametrize("status_code", [404, 429, 500])
def test_http_errors(status_code):
    """HTTP hata kodları başarısız sonuç oluşturmalıdır."""
    provider, _ = create_provider([
        FakeResponse(BOOTSTRAP, status_code=status_code)
    ])

    result = provider.collect("example.com")

    assert result.success is False
    assert str(status_code) in result.error


def test_invalid_responses():
    """Geçersiz JSON ve Bootstrap yanıtları reddedilmelidir."""
    provider_json, _ = create_provider([
        FakeResponse(
            json_error=JSONDecodeError("Geçersiz JSON", "", 0)
        )
    ])

    provider_bootstrap, _ = create_provider([
        FakeResponse({"invalid": True})
    ])

    assert provider_json.collect("example.com").success is False
    assert provider_bootstrap.collect("example.com").success is False


def test_domain_mismatch_and_insecure_redirect():
    """Domain uyuşmazlığı ve güvensiz yönlendirme reddedilmelidir."""
    provider_mismatch, _ = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse({**RDAP_DATA, "ldhName": "different.com"}),
    ])

    provider_redirect, _ = create_provider([
        FakeResponse(
            BOOTSTRAP,
            url="http://rdap.example.test",
        )
    ])

    mismatch = provider_mismatch.collect("example.com")
    redirect = provider_redirect.collect("example.com")

    assert mismatch.success is False
    assert "eşleşmiyor" in mismatch.error.lower()
    assert redirect.success is False
    assert "güvenli olmayan" in redirect.error.lower()


def test_date_handling():
    """Tarih dönüşümü ve domain yaşı kontrol edilir."""
    warnings = []

    valid = RDAPProvider._parse_date(
        "2024-01-01T03:00:00+03:00",
        "Kayıt tarihi",
        warnings,
    )

    naive = RDAPProvider._parse_date(
        "2024-01-01T00:00:00",
        "Kayıt tarihi",
        warnings,
    )

    invalid = RDAPProvider._parse_date(
        "invalid",
        "Kayıt tarihi",
        warnings,
    )

    age = RDAPProvider._calculate_domain_age(
        "2020-01-01T00:00:00Z"
    )

    assert valid == "2024-01-01T00:00:00Z"
    assert naive == "2024-01-01T00:00:00Z"
    assert invalid is None
    assert len(warnings) == 2
    assert age is not None and age >= 0
    assert RDAPProvider._calculate_domain_age(None) is None


def test_registrar_extraction():
    """Registrar bilgisi ve hatalı roles alanı kontrol edilir."""
    valid = RDAPProvider._extract_registrar(RDAP_DATA["entities"])

    invalid = RDAPProvider._extract_registrar([
        {
            "roles": "registrar",
            "vcardArray": [
                "vcard",
                [["fn", {}, "text", "Wrong Registrar"]],
            ],
        }
    ])

    assert valid == "Example Registrar"
    assert invalid is None
    assert RDAPProvider._extract_registrar([]) is None


def test_missing_registered_domain(monkeypatch):
    """Ana domain belirlenemezse HTTP isteği yapılmamalıdır."""
    monkeypatch.setattr(
        "modules.domain.providers.rdap.get_registered_domain",
        lambda domain: None,
    )

    provider, session = create_provider([])

    result = provider.collect("example.com")

    assert result.success is False
    assert session.calls == []


def test_missing_rdap_fields():
    """Eksik kayıt alanları başarılı sonuç ve uyarı oluşturmalıdır."""
    incomplete_data = {
        "ldhName": "example.com",
        "events": [],
        "entities": [],
    }

    provider, _ = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse(incomplete_data),
    ])

    result = provider.collect("example.com")

    assert result.success is True
    assert result.data["registration_date"] is None
    assert result.data["expiration_date"] is None
    assert result.data["registrar"] is None
    assert len(result.warnings) > 0


def test_invalid_registrar_vcard():
    """Bozuk vCard verisi registrar bilgisini None döndürmelidir."""
    entities = [
        {
            "roles": ["registrar"],
            "vcardArray": ["vcard", "invalid"],
        }
    ]

    assert RDAPProvider._extract_registrar(entities) is None


def test_user_agent():
    """HTTP oturumunda User-Agent başlığı bulunmalıdır."""
    provider, _ = create_provider([])

    assert provider.session.headers["User-Agent"] == (
        "Internet-Trust-Intelligence-Platform/1.0"
    )


# --------------------------------------------------
# RDAP Bootstrap servis doğrulama testleri
# --------------------------------------------------

@pytest.mark.parametrize(
    "service",
    [
        "invalid",
        [],
        [["com"]],
        ["com", ["https://rdap.example.test"]],
        [["com"], "https://rdap.example.test"],
        [["org"], ["https://rdap.example.test"]],
        [["com"], ["http://rdap.example.test"]],
        [["com"], ["https://user:pass@rdap.example.test"]],
        [["com"], ["not-a-valid-url"]],
        [["com"], [123, None]],
    ],
)
def test_find_rdap_server_skips_invalid_services(service):
    result = RDAPProvider._find_rdap_server(
        "example.com",
        {"services": [service]},
    )
    assert result is None


def test_find_rdap_server_uses_case_insensitive_tld():
    result = RDAPProvider._find_rdap_server(
        "example.COM",
        {"services": [[["COM"], ["https://rdap.example.test"]]]},
    )
    assert result == "https://rdap.example.test"


def test_find_rdap_server_skips_invalid_urls_before_valid_url():
    result = RDAPProvider._find_rdap_server(
        "example.com",
        {
            "services": [
                [["com"], [None, "http://invalid.test",
                           "https://user@invalid.test",
                           "https://rdap.valid.test"]]
            ]
        },
    )
    assert result == "https://rdap.valid.test"


# --------------------------------------------------
# Registrar ayrıştırma testleri
# --------------------------------------------------

@pytest.mark.parametrize(
    "entities",
    [
        "invalid",
        [None],
        [{"roles": "registrar"}],
        [{"roles": ["registrar"], "vcardArray": "invalid"}],
        [{"roles": ["registrar"], "vcardArray": ["vcard"]}],
        [{"roles": ["registrar"], "vcardArray": ["vcard", "invalid"]}],
        [{"roles": ["registrar"], "vcardArray": ["vcard", [
            "invalid",
            ["fn"],
            ["fn", {}, "text"],
            ["fn", {}, "text", 123],
            ["fn", {}, "text", "   "],
        ]]}],
    ],
)
def test_extract_registrar_rejects_invalid_entities(entities):
    assert RDAPProvider._extract_registrar(entities) is None


def test_extract_registrar_skips_invalid_entity_and_finds_valid_one():
    entities = [
        None,
        {"roles": ["registrar"], "vcardArray": ["vcard", "invalid"]},
        {
            "roles": ["registrar"],
            "vcardArray": [
                "vcard",
                [
                    ["fn", {}, "text", "  Valid Registrar  "],
                ],
            ],
        },
    ]

    assert RDAPProvider._extract_registrar(entities) == "Valid Registrar"


# --------------------------------------------------
# RDAP event ve yanıt alanı testleri
# --------------------------------------------------

def test_invalid_events_and_event_items_are_skipped():
    data = {
        "ldhName": "example.com",
        "events": [
            None,
            "invalid",
            {"eventAction": 123, "eventDate": "2020-01-01"},
            {"eventAction": "registration", "eventDate": 123},
        ],
        "entities": [],
    }

    provider, _ = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse(data),
    ])

    result = provider.collect("example.com")

    assert result.success is True
    assert result.data["registration_date"] is None
    assert result.data["expiration_date"] is None


def test_invalid_events_field_returns_warning():
    data = {
        "ldhName": "example.com",
        "events": "invalid",
        "entities": [],
    }

    provider, _ = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse(data),
    ])

    result = provider.collect("example.com")

    assert result.success is True
    assert any("events" in warning for warning in result.warnings)


@pytest.mark.parametrize(
    "response_data",
    [
        None,
        [],
        "invalid",
        123,
    ],
)
def test_non_dict_rdap_response_is_rejected(response_data):
    provider, _ = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse(response_data),
    ])

    result = provider.collect("example.com")

    assert result.success is False
    assert "JSON nesnesi" in result.error


def test_request_rejects_missing_hostname():
    provider, _ = create_provider([
        FakeResponse({}, url="https:///missing-host"),
    ])

    with pytest.raises(ValueError, match="güvenli olmayan"):
        provider._request("https://rdap.example.test")


def test_bootstrap_rejects_non_list_services():
    provider, _ = create_provider([
        FakeResponse({"services": "invalid"}),
    ])

    with pytest.raises(ValueError, match="Bootstrap yanıtı geçersiz"):
        provider._get_bootstrap_data()


def test_request_raises_for_http_503():
    provider, _ = create_provider([
        FakeResponse({}, status_code=503),
    ])

    with pytest.raises(RuntimeError, match="503"):
        provider._request("https://rdap.example.test")


def test_collection_fails_when_rdap_server_is_not_found():
    provider, session = create_provider([
        FakeResponse({"services": [[["org"], ["https://rdap.example.test"]]]}),
    ])

    result = provider.collect("example.com")

    assert result.success is False
    assert "RDAP sunucusu bulunamadı" in result.error
    assert len(session.calls) == 1


def test_last_registration_event_overwrites_previous_one():
    data = {
        "ldhName": "example.com",
        "events": [
            {
                "eventAction": "registration",
                "eventDate": "2020-01-01T00:00:00Z",
            },
            {
                "eventAction": "registration",
                "eventDate": "2021-01-01T00:00:00Z",
            },
            {
                "eventAction": "expiry",
                "eventDate": "2030-01-01T00:00:00Z",
            },
        ],
        "entities": [],
    }

    provider, _ = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse(data),
    ])

    result = provider.collect("example.com")

    assert result.success is True
    assert result.data["registration_date"] == "2021-01-01T00:00:00Z"


def test_non_registration_event_then_registration():
    """Registration olmayan event sonrasında kayıt tarihi doğru işlenmelidir."""
    data = {
        "ldhName": "example.com",
        "events": [
            {
                "eventAction": "last changed",
                "eventDate": "2022-01-01T00:00:00Z",
            },
            {
                "eventAction": "registration",
                "eventDate": "2021-01-01T00:00:00Z",
            },
        ],
        "entities": [],
    }

    provider, _ = create_provider([
        FakeResponse(BOOTSTRAP),
        FakeResponse(data),
    ])

    result = provider.collect("example.com")

    assert result.success is True
    assert result.data["registration_date"] == "2021-01-01T00:00:00Z"
    assert result.data["expiration_date"] is None
