import re
from typing import Any, Dict, List, Optional

from .findings import Finding, show
from .form import FormError, first, parse_form
from .records import Exchange
from .tokens import read_claims

GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange'
PREFIX = 'urn:ietf:params:oauth:token-type:'
ACCESS = PREFIX + 'access_token'
KNOWN = {PREFIX + name for name in ('access_token', 'refresh_token', 'id_token', 'saml1', 'saml2', 'jwt')}
ERRORS = {'invalid_request', 'invalid_client', 'invalid_grant', 'unauthorized_client', 'unsupported_grant_type', 'invalid_scope', 'invalid_target'}
URI = r"[A-Za-z][A-Za-z0-9+.\-]*:[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+"
SCOPE = r'[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*'


def uri(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(URI, value) is not None


def scope(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(SCOPE, value) is not None


def type_check(out: List[Finding], check: str, name: str, value: str) -> None:
    if not uri(value):
        out.append(Finding(check, 'error', '%s %s is not a URI' % (name, show(value))))
    elif value not in KNOWN:
        out.append(Finding(check, 'info', '%s %s is not one of the six token type URIs in RFC 8693' % (name, show(value))))


def request_check(out: List[Finding], params: Dict[str, List[str]]) -> None:
    def add(severity: str, message: str) -> None:
        out.append(Finding('request', severity, message))
    for name, values in params.items():
        if len(values) > 1 and name not in ('resource', 'audience'):
            add('error', 'parameter %s appears %d times; only resource and audience may repeat' % (show(name), len(values)))
    grant = first(params, 'grant_type')
    if grant is None:
        add('error', 'grant_type is missing')
    elif grant != GRANT:
        add('error', 'grant_type %s is not %s' % (show(grant), show(GRANT)))
    for name in ('subject_token', 'subject_token_type'):
        if first(params, name) is None:
            add('error', name + ' is missing')
    actor, actor_type = first(params, 'actor_token'), first(params, 'actor_token_type')
    if actor and not actor_type:
        add('error', 'actor_token_type is missing although actor_token is present')
    elif actor_type and not actor:
        add('error', 'actor_token_type is present without actor_token')
    for name in ('subject_token_type', 'actor_token_type', 'requested_token_type'):
        value = first(params, name)
        if value is not None:
            type_check(out, 'request', name, value)
    for value in params.get('resource', []):
        if '#' in value:
            add('error', 'resource %s has a fragment' % show(value))
        if not uri(value.split('#', 1)[0]):
            add('error', 'resource %s is not an absolute URI' % show(value))
    value = first(params, 'scope')
    if value is not None and not scope(value):
        add('error', 'scope %s does not match the RFC 6749 scope syntax' % show(value))
    for name in ('subject_token', 'actor_token'):
        value = first(params, name)
        if value is not None and read_claims(value) is None:
            add('info', name + ' is opaque (not a readable JWT); its claims are not checked')


def response_check(out: List[Finding], exchange: Exchange, params: Optional[Dict[str, List[str]]]) -> None:
    def add(severity: str, message: str) -> None:
        out.append(Finding('response', severity, message))
    response = exchange.response
    if exchange.status != 200:
        code = response.get('error')
        if exchange.status in (400, 401) and isinstance(code, str):
            if code not in ERRORS:
                add('info', 'error code %s is not one of the RFC 6749 or RFC 8693 codes (other codes are allowed)' % show(code))
        else:
            add('error', 'status %d is not a 400 or 401 error response with a string "error"' % exchange.status)
        return
    for name in ('access_token', 'issued_token_type', 'token_type'):
        if not isinstance(response.get(name), str) or not response[name]:
            add('error', name + ' is missing or not a non-empty string')
    issued_type, token_type = response.get('issued_token_type'), response.get('token_type')
    if isinstance(issued_type, str) and issued_type:
        type_check(out, 'response', 'issued_token_type', issued_type)
        if isinstance(token_type, str) and token_type:
            if token_type.lower() == 'n_a' and issued_type == ACCESS:
                add('warning', 'token_type N_A but issued_token_type is the access_token URI')
            elif token_type.lower() != 'n_a' and issued_type != ACCESS and uri(issued_type):
                add('info', 'token_type %s with issued_token_type %s (N_A is for a token not usable as an access token)' % (show(token_type), show(issued_type)))
    if 'expires_in' not in response:
        add('info', 'expires_in is absent (RECOMMENDED)')
    else:
        expires = response['expires_in']
        if isinstance(expires, str):
            add('warning', 'expires_in is the string %s, not a JSON number' % show(expires))
        elif type(expires) is not int or expires <= 0:
            add('error', 'expires_in %s is not a positive integer' % show(expires))
    token = response.get('access_token')
    claims = read_claims(token)
    if isinstance(token, str) and token and claims is None:
        add('info', 'access_token is opaque (not a readable JWT); its claims are not checked')
    if 'scope' in response:
        if not scope(response['scope']):
            add('error', 'response scope %s does not match the RFC 6749 scope syntax' % show(response['scope']))
    elif params is not None and claims is not None:
        asked, claim = first(params, 'scope'), claims.get('scope')
        if asked is not None and isinstance(claim, str) and set(asked.split(' ')) != set(claim.split(' ')):
            add('error', 'response has no scope, but the issued token scope %s differs from the requested scope %s' % (show(claim), show(asked)))


def actor_check(out: List[Finding], params: Dict[str, List[str]], subject: Optional[dict], actor: Optional[dict], issued: Optional[dict]) -> None:
    def add(severity: str, message: str) -> None:
        out.append(Finding('actor-claims', severity, message))
    for label, claims in (('subject token', subject), ('actor token', actor), ('issued token', issued)):
        if claims is None:
            continue
        path, current = 'act', claims
        while 'act' in current:
            current = current['act']
            if not isinstance(current, dict):
                add('error', '%s %s is not an object' % (label, path))
                break
            for key in ('exp', 'nbf', 'aud'):
                if key in current:
                    add('warning', '%s %s contains "%s", which is not meaningful there' % (label, path, key))
            path += '.act'
        if 'may_act' in claims:
            may = claims['may_act']
            if not isinstance(may, dict):
                add('error', '%s may_act is not an object' % label)
            else:
                for key in ('exp', 'nbf', 'aud'):
                    if key in may:
                        add('warning', '%s may_act contains "%s", which is not meaningful there' % (label, key))
    if issued is not None:
        act = issued.get('act')
        if isinstance(act, dict):
            depth, current = 0, act
            while isinstance(current, dict):
                depth += 1
                current = current.get('act')
            add('info', 'issued token act depth %d; only the outermost act is the current actor' % depth)
        has_actor = first(params, 'actor_token') is not None
        if 'act' in issued and not has_actor:
            add('warning', 'issued token carries act, but the request has no actor_token (delegation is impossible without one)')
        elif 'act' not in issued and has_actor:
            add('info', 'request has an actor_token but the issued token has no act (the server may have chosen impersonation)')
        if isinstance(act, dict) and actor is not None and 'sub' in act and 'sub' in actor and show(act['sub']) != show(actor['sub']):
            add('warning', 'issued act.sub %s differs from the actor token sub %s' % (show(act['sub']), show(actor['sub'])))
    if subject is not None and actor is not None and isinstance(subject.get('may_act'), dict):
        for key, value in subject['may_act'].items():
            if key not in ('exp', 'nbf', 'aud') and (key not in actor or show(value) != show(actor[key])):
                add('warning', 'subject token may_act member %s = %s is not repeated with the same value in the actor token' % (show(key), show(value)))


def times_check(out: List[Finding], response: Dict[str, Any], subject: Optional[dict], actor: Optional[dict], issued: Optional[dict]) -> None:
    def add(severity: str, message: str) -> None:
        out.append(Finding('times', severity, message))
    expires = response.get('expires_in')
    if type(expires) is not int or expires <= 0 or issued is None or type(issued.get('exp')) is not int:
        return
    exp = issued['exp']
    if type(issued.get('iat')) is int:
        diff = exp - issued['iat']
        if diff == expires:
            add('info', 'issued exp - iat equals expires_in %d' % expires)
        else:
            add('warning', 'issued exp - iat is %d, but expires_in is %d' % (diff, expires))
    t = exp - expires
    add('info', 'derived issue time T = exp - expires_in = %d' % t)
    for label, claims in (('subject token', subject), ('actor token', actor)):
        if claims is None:
            continue
        input_exp = claims.get('exp')
        if type(input_exp) is int:
            if t > input_exp:
                add('warning', 'T %d is later than the %s exp %d' % (t, label, input_exp))
            else:
                add('info', 'the %s has %d seconds left at T' % (label, input_exp - t))
        nbf = claims.get('nbf')
        if type(nbf) is int and t < nbf:
            add('warning', 'T %d is earlier than the %s nbf %d' % (t, label, nbf))
    if subject is not None and type(subject.get('exp')) is int and exp > subject['exp']:
        add('info', 'issued exp %d is later than the subject token exp %d (the input expiry may influence the output; it is not a bound)' % (exp, subject['exp']))


def check_exchange(exchange: Exchange) -> List[Finding]:
    out = []  # type: List[Finding]
    try:
        params = parse_form(exchange.request)
    except FormError as exc:
        out.append(Finding('request', 'error', 'request body is not a valid form: ' + str(exc)))
        params = None
    if params is not None:
        request_check(out, params)
    response_check(out, exchange, params)
    if params is not None and exchange.status == 200:
        subject = read_claims(first(params, 'subject_token'))
        actor = read_claims(first(params, 'actor_token'))
        issued = read_claims(exchange.response.get('access_token'))
        actor_check(out, params, subject, actor, issued)
        times_check(out, exchange.response, subject, actor, issued)
    return out
