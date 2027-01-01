import pytest

from modules.domain.analyzers.rules import _is_valid_number


@pytest.mark.parametrize(
    "value",
    [
        10**1000,
        -(10**1000),
    ],
)
def test_is_valid_number_returns_false_for_integer_overflow(value):
    assert _is_valid_number(value) is False
