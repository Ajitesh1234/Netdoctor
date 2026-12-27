"""Remove control characters from text that came from a server, before anyone displays it.

A banner or header can carry terminal escape sequences or bidirectional overrides that rewrite
what the person reading a report sees.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any

_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def clean(value: Any) -> Any:
    """``value`` with every string scrubbed. Lists, dicts and dataclasses are cleaned in place."""
    if isinstance(value, str):
        return _UNSAFE.sub("?", value) if _UNSAFE.search(value) else value
    if isinstance(value, list):
        value[:] = [clean(v) for v in value]
    elif isinstance(value, dict):
        for key in list(value):
            value[key] = clean(value[key])
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        for field in dataclasses.fields(value):
            old = getattr(value, field.name)
            new = clean(old)
            if new is not old:
                object.__setattr__(value, field.name, new)
    return value
