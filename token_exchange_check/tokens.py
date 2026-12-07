import base64
import re
from typing import Any, Optional
from .records import strict_json


def read_claims(token: Any) -> Optional[dict]:
    if not isinstance(token, str):
        return None
    parts = token.split('.')
    if len(parts) != 3 or any(not re.fullmatch(r'[A-Za-z0-9_-]*', part) for part in parts):
        return None
    decoded = []
    try:
        for part in parts[:2]:
            if not part or len(part) % 4 == 1:
                return None
            value = strict_json(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)).decode('utf-8'))
            if not isinstance(value, dict):
                return None
            decoded.append(value)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    return decoded[1]
