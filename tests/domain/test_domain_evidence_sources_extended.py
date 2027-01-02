import pytest

from modules.domain.evidence import sources


# ============================================================
# get_source
# ============================================================

def test_get_source_returns_supported_source():
    source = sources.get_source(sources.RDAP)

    assert source.code == sources.RDAP


@pytest.mark.parametrize("invalid_code", [None, 123, [], {}])
def test_get_source_rejects_non_string(invalid_code):
    with pytest.raises(TypeError):
        sources.get_source(invalid_code)


def test_get_source_rejects_unknown_code():
    with pytest.raises(ValueError, match="Desteklenmeyen"):
        sources.get_source("UNKNOWN_SOURCE")


# ============================================================
# get_finding_sources
# ============================================================

@pytest.mark.parametrize("invalid_code", ["", "   ", None, 123, [], {}])
def test_get_finding_sources_rejects_invalid_code(invalid_code):
    with pytest.raises(ValueError):
        sources.get_finding_sources(invalid_code)


def test_get_finding_sources_returns_configured_sources():
    finding_code = next(iter(sources.FINDING_SOURCE_MAP))

    result = sources.get_finding_sources(finding_code)

    assert result == sources.FINDING_SOURCE_MAP[finding_code]
    assert isinstance(result, tuple)


def test_get_finding_sources_returns_empty_tuple_for_unknown_code():
    assert sources.get_finding_sources("UNKNOWN_FINDING") == ()


# ============================================================
# get_feature_source
# ============================================================

@pytest.mark.parametrize("invalid_name", [None, 123, [], {}])
def test_get_feature_source_rejects_non_string(invalid_name):
    with pytest.raises(TypeError):
        sources.get_feature_source(invalid_name)


def test_get_feature_source_returns_configured_source():
    feature_name = next(iter(sources.FEATURE_SOURCE_MAP))

    assert (
        sources.get_feature_source(feature_name)
        == sources.FEATURE_SOURCE_MAP[feature_name]
    )


def test_get_feature_source_returns_none_for_unknown_feature():
    assert sources.get_feature_source("unknown_feature") is None


# ============================================================
# get_source_field
# ============================================================

@pytest.mark.parametrize("invalid_field", [None, 123, [], {}])
def test_get_source_field_rejects_non_string_field(invalid_field):
    with pytest.raises(TypeError):
        sources.get_source_field(sources.RDAP, invalid_field)


def test_get_source_field_returns_configured_path():
    field_name = next(iter(sources.SOURCE_FIELD_MAP[sources.RDAP]))

    result = sources.get_source_field(sources.RDAP, field_name)

    assert result == sources.SOURCE_FIELD_MAP[sources.RDAP][field_name]


def test_get_source_field_returns_none_for_unknown_field():
    assert sources.get_source_field(sources.RDAP, "unknown_field") is None


def test_get_source_field_rejects_unknown_source():
    with pytest.raises(ValueError):
        sources.get_source_field("UNKNOWN_SOURCE", "field")


# ============================================================
# validate_source_configuration
# ============================================================

def test_validate_source_configuration_accepts_valid_configuration():
    sources.validate_source_configuration()


def test_validation_rejects_duplicate_source_codes(monkeypatch):
    original = sources.SOURCE_DEFINITIONS

    monkeypatch.setattr(
        sources,
        "SOURCE_DEFINITIONS",
        original + (original[0],),
    )

    with pytest.raises(ValueError, match="yinelenen kaynak kodu"):
        sources.validate_source_configuration()


def test_validation_rejects_mismatched_supported_codes(monkeypatch):
    monkeypatch.setattr(
        sources,
        "SUPPORTED_SOURCE_CODES",
        frozenset(),
    )

    with pytest.raises(ValueError, match="eşleşmiyor"):
        sources.validate_source_configuration()


def test_validation_rejects_empty_feature_name(monkeypatch):
    monkeypatch.setattr(
        sources,
        "FEATURE_SOURCE_MAP",
        {"": sources.RDAP},
    )

    with pytest.raises(ValueError, match="Boş feature adı"):
        sources.validate_source_configuration()


def test_validation_rejects_invalid_feature_source(monkeypatch):
    monkeypatch.setattr(
        sources,
        "FEATURE_SOURCE_MAP",
        {"test_feature": "INVALID_SOURCE"},
    )

    with pytest.raises(ValueError, match="geçersiz kaynak"):
        sources.validate_source_configuration()


def test_validation_rejects_empty_finding_code(monkeypatch):
    monkeypatch.setattr(
        sources,
        "FINDING_SOURCE_MAP",
        {"": (sources.RDAP,)},
    )

    with pytest.raises(ValueError, match="Boş finding kodu"):
        sources.validate_source_configuration()


def test_validation_rejects_finding_without_sources(monkeypatch):
    monkeypatch.setattr(
        sources,
        "FINDING_SOURCE_MAP",
        {"TEST_FINDING": ()},
    )

    with pytest.raises(ValueError, match="kaynak tanımlanmamış"):
        sources.validate_source_configuration()


def test_validation_rejects_duplicate_finding_sources(monkeypatch):
    monkeypatch.setattr(
        sources,
        "FINDING_SOURCE_MAP",
        {"TEST_FINDING": (sources.RDAP, sources.RDAP)},
    )

    with pytest.raises(ValueError, match="yinelenen kaynak"):
        sources.validate_source_configuration()


def test_validation_rejects_invalid_finding_source(monkeypatch):
    monkeypatch.setattr(
        sources,
        "FINDING_SOURCE_MAP",
        {"TEST_FINDING": ("INVALID_SOURCE",)},
    )

    with pytest.raises(ValueError, match="geçersiz kaynak"):
        sources.validate_source_configuration()


def test_validation_rejects_invalid_source_field_code(monkeypatch):
    monkeypatch.setattr(
        sources,
        "SOURCE_FIELD_MAP",
        {"INVALID_SOURCE": {}},
    )

    with pytest.raises(ValueError, match="Alan eşleştirmesinde geçersiz kaynak"):
        sources.validate_source_configuration()


def test_validation_rejects_non_dict_source_fields(monkeypatch):
    monkeypatch.setattr(
        sources,
        "SOURCE_FIELD_MAP",
        {sources.RDAP: []},
    )

    with pytest.raises(TypeError, match="dictionary olmalıdır"):
        sources.validate_source_configuration()


@pytest.mark.parametrize(
    "field_map",
    [
        {"": "rdap.test"},
        {"test": ""},
        {" ": "rdap.test"},
        {"test": " "},
    ],
)
def test_validation_rejects_empty_field_mapping(monkeypatch, field_map):
    monkeypatch.setattr(
        sources,
        "SOURCE_FIELD_MAP",
        {sources.RDAP: field_map},
    )

    with pytest.raises(ValueError, match="boş alan eşleştirmesi"):
        sources.validate_source_configuration()


def test_dnssec_finding_maps_to_dns_source():
    assert sources.get_finding_sources("DNSSEC_DISABLED") == (
        sources.DNS,
    )


def test_dns_ds_fields_map_to_dns_source():
    assert sources.get_feature_source("dns_ds_record_count") == sources.DNS
    assert sources.get_feature_source("dnssec_enabled") == sources.DNS
    assert sources.get_source_field(sources.DNS, "DS") == "dns.DS"
