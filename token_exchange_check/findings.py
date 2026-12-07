import json
from typing import Any, NamedTuple


class Finding(NamedTuple):
    check: str
    severity: str
    message: str


SEVERITIES = ("error", "warning", "info")


def show(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True)
