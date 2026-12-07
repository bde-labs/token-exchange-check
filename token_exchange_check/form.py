import re
from typing import Dict, List, Optional
from urllib.parse import unquote_to_bytes


class FormError(ValueError):
    pass


def parse_form(body: str) -> Dict[str, List[str]]:
    for offset, char in enumerate(body):
        if not re.fullmatch(r'[A-Za-z0-9\-._~*%+=&]', char):
            raise FormError('character U+%04X at offset %d is outside the form allowlist' % (ord(char), offset))
    result = {}  # type: Dict[str, List[str]]
    if not body:
        return result
    for number, pair in enumerate(body.split('&'), 1):
        if '=' not in pair:
            raise FormError("pair %d has no '='" % number)
        parts = pair.split('=', 1)
        decoded = []  # type: List[str]
        for part in parts:
            if re.search(r'%(?![0-9A-Fa-f]{2})', part):
                raise FormError('pair %d has a bad percent escape' % number)
            try:
                decoded.append(unquote_to_bytes(part.replace('+', ' ')).decode('utf-8'))
            except UnicodeDecodeError:
                raise FormError('pair %d is not UTF-8 after decoding' % number)
        name, value = decoded
        if not name:
            raise FormError('pair %d has an empty name' % number)
        if value:
            result.setdefault(name, []).append(value)
    return result


def first(params: Dict[str, List[str]], name: str) -> Optional[str]:
    values = params.get(name, [])
    return values[0] if values else None
