import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))


def make_response(status=200, json_data=None, text=""):
    resp = MagicMock()
    resp.status_code = status
    if json_data is None:
        resp.json.side_effect = ValueError("no json")
    else:
        resp.json.return_value = json_data
    resp.text = text
    return resp


def make_session(*responses):
    """Sırasıyla verilen yanıtları döndüren sahte requests.Session."""
    session = MagicMock()
    session.headers = {}
    session.request.side_effect = list(responses)
    return session


@pytest.fixture
def no_sleep():
    return lambda seconds: None
