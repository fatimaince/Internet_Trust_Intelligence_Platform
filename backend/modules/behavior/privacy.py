"""Public Behavior projections. Never change URL identity during collection or scoring."""

import re
from typing import Any

# Free-form observations (titles, CSP reports, MIME parameters, finding evidence)
# may include links as part of a larger string.
_LINK = re.compile(r"""(?i)(?:https?://|//|(?<![\w.-])[\w.-]*/|(?<![\w.-])[\w.-]+\.[a-z]{2,})[^\s<>"]*""")
_USERINFO = re.compile(r"^((?:https?:)?//)?[^/]*@", re.I)


def _address(value: str) -> str:
    base = value.split("?", 1)[0].split("#", 1)[0]
    return _USERINFO.sub(r"\1", base).strip() or "[redacted]"


def public_data(value: Any, field: str = "") -> Any:
    """Copy nested API/evidence data, including links inside free-text observations."""
    if isinstance(value, dict):
        return {key: public_data(item, key) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [public_data(item, field) for item in value]
    if isinstance(value, str):
        if field in {"target", "entity", "from", "to", "url"}:
            return _address(value)
        if any(char in value for char in "?#@"):
            return _LINK.sub(lambda match: _address(match.group()), value)
    return value
