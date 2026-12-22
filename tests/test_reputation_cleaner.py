from copy import deepcopy

import pytest
from pydantic import ValidationError

from modules.reputation.cleaner import clean_reputation_raw_data


@pytest.fixture
def raw_data():
    return {
        "indicators": [
            {
                "provider": " VirusTotal ",
                "verdict": "malicious",
                "threat_type": " Phishing ",
                "reference": " "
            },
            {
                "provider": " OpenPhish ",
                "verdict": "unknown",
                "threat_type": None,
                "reference": None
            }
        ],
        "blacklist_matches": [
            "urlhaus",
            "URLHAUS",
            " openphish ",
            "",
            "   "
        ],
        "phishing_indicators": [
            "https://example.com/Login",
            "https://example.com/Login",
            ""
        ],
        "malware_indicators": [
            " Trojan ",
            "Trojan",
            ""
        ]
    }


def test_clean_provider_names(raw_data):
    result = clean_reputation_raw_data(raw_data)

    assert result["indicators"][0]["provider"] == "virustotal"
    assert result["indicators"][1]["provider"] == "openphish"


def test_clean_threat_type(raw_data):
    result = clean_reputation_raw_data(raw_data)

    assert result["indicators"][0]["threat_type"] == "phishing"


def test_empty_reference_becomes_none(raw_data):
    result = clean_reputation_raw_data(raw_data)

    assert result["indicators"][0]["reference"] is None


def test_clean_blacklist_matches(raw_data):
    result = clean_reputation_raw_data(raw_data)

    assert result["blacklist_matches"] == [
        "urlhaus",
        "openphish"
    ]


def test_clean_phishing_indicators(raw_data):
    result = clean_reputation_raw_data(raw_data)

    assert result["phishing_indicators"] == [
        "https://example.com/Login"
    ]


def test_clean_malware_indicators(raw_data):
    result = clean_reputation_raw_data(raw_data)

    assert result["malware_indicators"] == ["Trojan"]


def test_unknown_verdict_is_preserved(raw_data):
    result = clean_reputation_raw_data(raw_data)

    assert result["indicators"][1]["verdict"] == "unknown"


def test_original_data_is_not_modified(raw_data):
    original = deepcopy(raw_data)

    result = clean_reputation_raw_data(raw_data)

    assert raw_data == original
    assert result is not raw_data


def test_invalid_verdict_is_rejected(raw_data):
    raw_data["indicators"][0]["verdict"] = "invalid"

    with pytest.raises(ValidationError):
        clean_reputation_raw_data(raw_data)


def test_cleaning_is_idempotent(raw_data):
    first_result = clean_reputation_raw_data(raw_data)
    second_result = clean_reputation_raw_data(first_result)

    assert first_result == second_result

def test_empty_raw_data():
    result = clean_reputation_raw_data({})

    assert result == {
        "indicators": [],
        "blacklist_matches": [],
        "phishing_indicators": [],
        "malware_indicators": []
    }


def test_url_case_is_preserved(raw_data):
    raw_data["phishing_indicators"] = [
        "https://example.com/Login",
        "https://example.com/login"
    ]

    result = clean_reputation_raw_data(raw_data)

    assert result["phishing_indicators"] == [
        "https://example.com/Login",
        "https://example.com/login"
    ]


def test_conflicting_verdicts_are_preserved(raw_data):
    raw_data["indicators"] = [
        {
            "provider": "virustotal",
            "verdict": "malicious"
        },
        {
            "provider": "alienvault_otx",
            "verdict": "harmless"
        }
    ]

    result = clean_reputation_raw_data(raw_data)

    assert len(result["indicators"]) == 2
    assert result["indicators"][0]["verdict"] == "malicious"
    assert result["indicators"][1]["verdict"] == "harmless"    