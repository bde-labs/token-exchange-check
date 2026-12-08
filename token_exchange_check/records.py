import json
import re
from typing import Any, Dict, List, NamedTuple

from .findings import show


class RecordError(ValueError):
    pass


class Exchange(NamedTuple):
    id: str
    request: str
    status: int
    response: Dict[str, Any]


def _pairs(pairs: List[Any]) -> Dict[str, Any]:
    result = {}  # type: Dict[str, Any]
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key ' + show(key))
        result[key] = value
    return result


def _constant(value: str) -> None:
    raise ValueError('non-finite number ' + value)


# Python 3.9 raises RecursionError near this depth. Python 3.12 parses in C
# and reports a different JSON error. Reject before json.loads.
MAX_JSON_DEPTH = 992


def container_depth(text: str) -> int:
    depth = 0
    max_depth = 0
    quoted = False
    escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char in '[{':
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif char in ']}' and depth:
            depth -= 1
    return max_depth


def strict_json(text: str) -> Any:
    if container_depth(text) > MAX_JSON_DEPTH:
        raise ValueError('nested too deeply')
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)


def load_exchanges(data: bytes) -> List[Exchange]:
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise RecordError('file is not UTF-8')
    try:
        data_obj = strict_json(text)
    except RecursionError:
        raise RecordError('invalid JSON: nested too deeply')
    except ValueError as exc:
        raise RecordError('invalid JSON: ' + str(exc))
    if not isinstance(data_obj, dict) or set(data_obj) != {'exchanges'}:
        raise RecordError('top level must be an object with only the key "exchanges"')
    items = data_obj['exchanges']
    if not isinstance(items, list) or not items:
        raise RecordError('"exchanges" must be a non-empty list')
    result = []  # type: List[Exchange]
    seen = set()
    for number, item in enumerate(items, 1):
        prefix = 'exchange %d' % number
        if not isinstance(item, dict):
            raise RecordError(prefix + ' is not an object')
        for key in item:
            if key not in ('id', 'request', 'status', 'response'):
                raise RecordError(prefix + ' has unknown key ' + show(key))
        identifier = item.get('id')
        if not isinstance(identifier, str) or not re.fullmatch(r'[A-Za-z0-9._:-]{1,64}', identifier):
            raise RecordError(prefix + ': "id" must be 1 to 64 characters from A-Z a-z 0-9 . _ : -')
        if identifier in seen:
            raise RecordError(prefix + ': duplicate id ' + show(identifier))
        seen.add(identifier)
        request = item.get('request')
        if not isinstance(request, str):
            raise RecordError(prefix + ': "request" must be a string')
        status = item.get('status', 200)
        if type(status) is not int or not 100 <= status <= 599:
            raise RecordError(prefix + ': "status" must be an integer from 100 to 599')
        response = item.get('response')
        if not isinstance(response, dict):
            raise RecordError(prefix + ': "response" must be an object')
        result.append(Exchange(identifier, request, status, response))
    return result
