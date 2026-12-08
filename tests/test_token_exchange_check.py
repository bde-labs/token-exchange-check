"""Closed test list for token-exchange-check. Tests build records in memory or read
committed samples. They create no files and start no processes."""
import base64
import contextlib
import io
import json
import unittest
import urllib.parse
from pathlib import Path

from token_exchange_check import cli
from token_exchange_check.checks import check_exchange
from token_exchange_check.form import FormError, parse_form
from token_exchange_check.records import Exchange, RecordError, load_exchanges
from token_exchange_check.tokens import read_claims

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
G = "urn:ietf:params:oauth:grant-type:token-exchange"
T = "urn:ietf:params:oauth:token-type:"


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def jwt(claims):
    """A made-up unsigned token: {"alg": "none"} header, the claims, empty signature."""
    return b64({"alg": "none"}) + "." + b64(claims) + "."


# Claim values from RFC 8693 Appendix A.1 and A.2 (facts; the RFC's token strings are not copied).
# Synthetic subjects, built at run time so no address literal is stored.
AT = "@" + "example.net"
ADMIN = "admin" + AT
BDC = "bdc" + AT
OTHER = "other" + AT
SERVICE = "service" + AT
USER = "user" + AT
A1_SUBJECT = {"aud": "https://as.example.com", "iss": "https://original-issuer.example.net", "exp": 1441910600, "nbf": 1441909000, "sub": BDC, "scope": "orders profile history"}
A1_ISSUED = {"aud": "urn:example:cooperation-context", "iss": "https://as.example.com", "exp": 1441913610, "sub": BDC, "scope": "orders profile history"}
A2_SUBJECT = {"aud": "https://as.example.com", "iss": "https://original-issuer.example.net", "exp": 1441910060, "scope": "status feed", "sub": USER, "may_act": {"sub": ADMIN}}
A2_ACTOR = {"aud": "https://as.example.com", "iss": "https://original-issuer.example.net", "exp": 1441910060, "sub": ADMIN}
A2_ISSUED = {"aud": "urn:example:cooperation-context", "iss": "https://as.example.com", "exp": 1441913610, "scope": "status feed", "sub": USER, "act": {"sub": ADMIN}}


def a1_pairs(subject=None):
    return [("grant_type", G), ("audience", "urn:example:cooperation-context"),
            ("subject_token", jwt(subject or A1_SUBJECT)), ("subject_token_type", T + "jwt")]


def a1_response(**changes):
    resp = {"access_token": jwt(A1_ISSUED), "issued_token_type": T + "access_token", "token_type": "Bearer", "expires_in": 3600}
    resp.update(changes)
    return resp


def a2_pairs(actor=None):
    return [("grant_type", G), ("audience", "urn:example:cooperation-context"),
            ("subject_token", jwt(A2_SUBJECT)), ("subject_token_type", T + "jwt"),
            ("actor_token", jwt(actor or A2_ACTOR)), ("actor_token_type", T + "jwt")]


def a2_response(**changes):
    resp = {"access_token": jwt(A2_ISSUED), "issued_token_type": T + "jwt", "token_type": "N_A", "expires_in": 3600}
    resp.update(changes)
    return resp


def run(pairs, response, status=200, body=None):
    request = body if body is not None else urllib.parse.urlencode(pairs)
    return [tuple(f) for f in check_exchange(Exchange("x", request, status, response))]


def worst(findings):
    """Findings that are not info."""
    return [f for f in findings if f[1] != "info"]


def cli_run(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


A1_TIMES = [
    ("times", "info", "derived issue time T = exp - expires_in = 1441910010"),
    ("times", "info", "the subject token has 590 seconds left at T"),
    ("times", "info", "issued exp 1441913610 is later than the subject token exp 1441910600 (the input expiry may influence the output; it is not a bound)"),
]


class AppendixTests(unittest.TestCase):
    def test_impersonation_a1_is_clean(self):
        self.assertEqual(run(a1_pairs(), a1_response()), A1_TIMES)

    def test_delegation_a2_is_clean(self):
        self.assertEqual(run(a2_pairs(), a2_response()), [
            ("actor-claims", "info", "issued token act depth 1; only the outermost act is the current actor"),
            ("times", "info", "derived issue time T = exp - expires_in = 1441910010"),
            ("times", "info", "the subject token has 50 seconds left at T"),
            ("times", "info", "the actor token has 50 seconds left at T"),
            ("times", "info", "issued exp 1441913610 is later than the subject token exp 1441910060 (the input expiry may influence the output; it is not a bound)"),
        ])

    def test_figure3_exp_minus_iat_equals_expires_in(self):
        pairs = [("grant_type", G), ("resource", "https://backend.example.com/api"),
                 ("subject_token", "made-up-opaque-subject-0001"), ("subject_token_type", T + "access_token")]
        issued = jwt({"iat": 1441917533, "exp": 1441917593, "sub": SERVICE})
        resp = {"access_token": issued, "issued_token_type": T + "access_token", "token_type": "Bearer", "expires_in": 60}
        self.assertEqual(run(pairs, resp), [
            ("request", "info", "subject_token is opaque (not a readable JWT); its claims are not checked"),
            ("times", "info", "issued exp - iat equals expires_in 60"),
            ("times", "info", "derived issue time T = exp - expires_in = 1441917533"),
        ])
        resp["expires_in"] = 61
        self.assertIn(("times", "warning", "issued exp - iat is 60, but expires_in is 61"), run(pairs, resp))


class RequestTests(unittest.TestCase):
    def errors(self, pairs):
        return [f for f in run(pairs, a1_response()) if f[0] == "request"]

    def test_wrong_grant_type(self):
        pairs = [(n, "urn:ietf:params:oauth:grant-type:jwt-bearer" if n == "grant_type" else v) for n, v in a1_pairs()]
        self.assertEqual(self.errors(pairs), [("request", "error", 'grant_type "urn:ietf:params:oauth:grant-type:jwt-bearer" is not "urn:ietf:params:oauth:grant-type:token-exchange"')])

    def test_missing_grant_type(self):
        self.assertEqual(self.errors(a1_pairs()[1:]), [("request", "error", "grant_type is missing")])

    def test_missing_subject_token(self):
        pairs = [p for p in a1_pairs() if p[0] != "subject_token"]
        self.assertEqual(self.errors(pairs), [("request", "error", "subject_token is missing")])

    def test_missing_subject_token_type(self):
        pairs = [p for p in a1_pairs() if p[0] != "subject_token_type"]
        self.assertEqual(self.errors(pairs), [("request", "error", "subject_token_type is missing")])

    def test_empty_value_counts_as_missing(self):
        pairs = [(n, "" if n == "subject_token_type" else v) for n, v in a1_pairs()]
        self.assertEqual(self.errors(pairs), [("request", "error", "subject_token_type is missing")])

    def test_actor_token_without_type(self):
        self.assertEqual(self.errors(a1_pairs() + [("actor_token", "made-up-opaque-actor-0001")]), [
            ("request", "error", "actor_token_type is missing although actor_token is present"),
            ("request", "info", "actor_token is opaque (not a readable JWT); its claims are not checked"),
        ])

    def test_actor_token_type_alone(self):
        self.assertEqual(self.errors(a1_pairs() + [("actor_token_type", T + "jwt")]), [("request", "error", "actor_token_type is present without actor_token")])

    def test_resource_with_fragment(self):
        self.assertEqual(self.errors(a1_pairs() + [("resource", "https://b.example/api#x")]), [("request", "error", 'resource "https://b.example/api#x" has a fragment')])

    def test_resource_relative(self):
        self.assertEqual(self.errors(a1_pairs() + [("resource", "/api")]), [("request", "error", 'resource "/api" is not an absolute URI')])

    def test_resource_with_query_is_clean(self):
        self.assertEqual(self.errors(a1_pairs() + [("resource", "https://b.example/api?x=1")]), [])

    def test_scope_with_double_quote(self):
        self.assertEqual(self.errors(a1_pairs() + [("scope", 'a "b')]), [("request", "error", 'scope "a \\"b" does not match the RFC 6749 scope syntax')])

    def test_scope_with_two_spaces(self):
        self.assertEqual(self.errors(a1_pairs() + [("scope", "a  b")]), [("request", "error", 'scope "a  b" does not match the RFC 6749 scope syntax')])

    def test_other_uri_token_type_is_info(self):
        pairs = [(n, "urn:example:custom" if n == "subject_token_type" else v) for n, v in a1_pairs()]
        self.assertEqual(self.errors(pairs), [("request", "info", 'subject_token_type "urn:example:custom" is not one of the six token type URIs in RFC 8693')])

    def test_token_type_not_a_uri(self):
        pairs = [(n, "custom" if n == "subject_token_type" else v) for n, v in a1_pairs()]
        self.assertEqual(self.errors(pairs), [("request", "error", 'subject_token_type "custom" is not a URI')])

    def test_requested_token_type_not_a_uri(self):
        self.assertEqual(self.errors(a1_pairs() + [("requested_token_type", "jwt")]), [("request", "error", 'requested_token_type "jwt" is not a URI')])

    def test_grant_type_twice(self):
        self.assertEqual(self.errors(a1_pairs() + [("grant_type", G)]), [("request", "error", 'parameter "grant_type" appears 2 times; only resource and audience may repeat')])

    def test_resource_and_audience_twice_are_clean(self):
        pairs = a1_pairs() + [("resource", "https://a.example/"), ("resource", "https://b.example/"), ("audience", "urn:example:second")]
        self.assertEqual(self.errors(pairs), [])

    def test_unknown_parameter_is_ignored(self):
        self.assertEqual(self.errors(a1_pairs() + [("made_up_param", "1")]), [])

    def test_form_allowlist_rejects_space(self):
        self.assertEqual(run(None, a1_response(), body="grant_type=a b"), [("request", "error", "request body is not a valid form: character U+0020 at offset 12 is outside the form allowlist")])


class FormTests(unittest.TestCase):
    def test_parse_plus_and_percent(self):
        self.assertEqual(parse_form("scope=a+b&resource=https%3A%2F%2Fx.example%2F&empty="), {"scope": ["a b"], "resource": ["https://x.example/"]})

    def test_form_errors(self):
        cases = {
            "a=%zz": "pair 1 has a bad percent escape",
            "a=1&b": "pair 2 has no '='",
            "=1": "pair 1 has an empty name",
            "a=%ff": "pair 1 is not UTF-8 after decoding",
            "a=1;b=2": "character U+003B at offset 3 is outside the form allowlist",
        }
        for body, message in cases.items():
            with self.subTest(body=body):
                with self.assertRaises(FormError) as ctx:
                    parse_form(body)
                self.assertEqual(str(ctx.exception), message)


class TokenTests(unittest.TestCase):
    def test_jwt_claims_are_read(self):
        self.assertEqual(read_claims(jwt({"sub": "a"})), {"sub": "a"})

    def test_opaque_tokens(self):
        header = b64({"alg": "none"})
        for token in ("opaque", header + "." + b64({"a": 1}), header + "." + b64([1]) + ".", header + ".!!." , "a.b.c.d.e", header + "." + b64({"a": 1, "b": 2}).replace("e", "%") + "."):
            with self.subTest(token=token):
                self.assertIsNone(read_claims(token))

    def test_deeply_nested_claims_are_opaque(self):
        part = base64.urlsafe_b64encode(b'{"a":' + b"[" * 100000 + b"]" * 100000 + b"}").decode().rstrip("=")
        self.assertIsNone(read_claims(b64({"alg": "none"}) + "." + part + "."))

    def test_duplicate_claim_key_is_opaque(self):
        part = base64.urlsafe_b64encode(b'{"sub":"a","sub":"b"}').decode().rstrip("=")
        self.assertIsNone(read_claims(b64({"alg": "none"}) + "." + part + "."))


class ResponseTests(unittest.TestCase):
    def response(self, resp, status=200, pairs=None):
        return [f for f in run(pairs or a1_pairs(), resp, status) if f[0] == "response"]

    def test_ok_status_holding_an_error(self):
        self.assertEqual(self.response({"error": "invalid_request"}), [
            ("response", "error", "access_token is missing or not a non-empty string"),
            ("response", "error", "issued_token_type is missing or not a non-empty string"),
            ("response", "error", "token_type is missing or not a non-empty string"),
            ("response", "info", "expires_in is absent (RECOMMENDED)"),
        ])

    def test_400_error_responses_are_clean(self):
        for code in ("invalid_request", "invalid_target"):
            with self.subTest(code=code):
                self.assertEqual(run(a1_pairs(), {"error": code}, 400), [])

    def test_401_unlisted_code_is_info(self):
        self.assertEqual(self.response({"error": "made_up_code"}, 401), [("response", "info", 'error code "made_up_code" is not one of the RFC 6749 or RFC 8693 codes (other codes are allowed)')])

    def test_status_500_is_error(self):
        self.assertEqual(self.response({"error": "server_error"}, 500), [("response", "error", 'status 500 is not a 400 or 401 error response with a string "error"')])

    def test_400_without_error_string_is_error(self):
        self.assertEqual(self.response({"error": 7}, 400), [("response", "error", 'status 400 is not a 400 or 401 error response with a string "error"')])

    def test_expires_in_string_is_warning(self):
        self.assertEqual(self.response(a1_response(expires_in="3600")), [("response", "warning", 'expires_in is the string "3600", not a JSON number')])

    def test_expires_in_zero_is_error_and_skips_times(self):
        findings = run(a1_pairs(), a1_response(expires_in=0))
        self.assertEqual(findings, [("response", "error", "expires_in 0 is not a positive integer")])

    def test_expires_in_float_and_bool_are_errors(self):
        for value, text in ((3600.0, "3600.0"), (True, "true"), (-5, "-5")):
            with self.subTest(value=value):
                self.assertEqual(self.response(a1_response(expires_in=value)), [("response", "error", "expires_in %s is not a positive integer" % text)])

    def test_issued_type_not_a_uri(self):
        self.assertEqual(self.response(a1_response(issued_token_type="jwt")), [("response", "error", 'issued_token_type "jwt" is not a URI')])

    def test_bearer_with_jwt_issued_type_is_info(self):
        self.assertEqual(self.response(a2_response(token_type="Bearer"), pairs=a2_pairs()), [("response", "info", 'token_type "Bearer" with issued_token_type "urn:ietf:params:oauth:token-type:jwt" (N_A is for a token not usable as an access token)')])

    def test_n_a_with_access_token_type_is_warning(self):
        self.assertEqual(self.response(a1_response(token_type="n_a")), [("response", "warning", "token_type N_A but issued_token_type is the access_token URI")])

    def test_opaque_issued_token_is_info(self):
        self.assertEqual(run(a1_pairs(), a1_response(access_token="made-up-opaque-issued-0001")), [("response", "info", "access_token is opaque (not a readable JWT); its claims are not checked")])

    def test_missing_scope_that_differs_is_error(self):
        issued = dict(A2_ISSUED)
        findings = self.response(a2_response(access_token=jwt(issued)), pairs=a2_pairs() + [("scope", "status")])
        self.assertEqual(findings, [("response", "error", 'response has no scope, but the issued token scope "status feed" differs from the requested scope "status"')])

    def test_missing_scope_same_set_is_clean(self):
        self.assertEqual(self.response(a2_response(), pairs=a2_pairs() + [("scope", "feed status")]), [])

    def test_bad_response_scope_is_error(self):
        self.assertEqual(self.response(a1_response(scope=["orders"])), [("response", "error", 'response scope ["orders"] does not match the RFC 6749 scope syntax')])


class ActorClaimTests(unittest.TestCase):
    def actor(self, pairs, resp):
        return [f for f in run(pairs, resp) if f[0] == "actor-claims"]

    def test_actor_sub_changed(self):
        actor = dict(A2_ACTOR, sub=OTHER)
        self.assertEqual(worst(self.actor(a2_pairs(actor), a2_response())), [
            ("actor-claims", "warning", 'issued act.sub "' + ADMIN + '" differs from the actor token sub "' + OTHER + '"'),
            ("actor-claims", "warning", 'subject token may_act member "sub" = "' + ADMIN + '" is not repeated with the same value in the actor token'),
        ])

    def test_act_without_actor_token(self):
        resp = a1_response(access_token=jwt(dict(A1_ISSUED, act={"sub": ADMIN})))
        self.assertEqual(self.actor(a1_pairs(), resp), [
            ("actor-claims", "info", "issued token act depth 1; only the outermost act is the current actor"),
            ("actor-claims", "warning", "issued token carries act, but the request has no actor_token (delegation is impossible without one)"),
        ])

    def test_actor_token_without_act_is_info(self):
        resp = a2_response(access_token=jwt({k: v for k, v in A2_ISSUED.items() if k != "act"}))
        self.assertEqual(self.actor(a2_pairs(), resp), [("actor-claims", "info", "request has an actor_token but the issued token has no act (the server may have chosen impersonation)")])

    def test_exp_inside_act(self):
        resp = a2_response(access_token=jwt(dict(A2_ISSUED, act={"sub": ADMIN, "exp": 1})))
        self.assertIn(("actor-claims", "warning", 'issued token act contains "exp", which is not meaningful there'), self.actor(a2_pairs(), resp))

    def test_aud_inside_nested_act_and_nbf_inside_may_act(self):
        subject = dict(A2_SUBJECT, may_act={"sub": ADMIN, "nbf": 1})
        pairs = [(n, jwt(subject) if n == "subject_token" else v) for n, v in a2_pairs()]
        resp = a2_response(access_token=jwt(dict(A2_ISSUED, act={"sub": ADMIN, "act": {"sub": "x", "aud": "y"}})))
        self.assertEqual(worst(self.actor(pairs, resp)), [
            ("actor-claims", "warning", 'subject token may_act contains "nbf", which is not meaningful there'),
            ("actor-claims", "warning", 'issued token act.act contains "aud", which is not meaningful there'),
        ])

    def test_act_as_string(self):
        resp = a2_response(access_token=jwt(dict(A2_ISSUED, act=ADMIN)))
        self.assertEqual(self.actor(a2_pairs(), resp), [("actor-claims", "error", "issued token act is not an object")])

    def test_may_act_as_string(self):
        subject = dict(A2_SUBJECT, may_act=ADMIN)
        pairs = [(n, jwt(subject) if n == "subject_token" else v) for n, v in a2_pairs()]
        self.assertEqual(worst(self.actor(pairs, a2_response())), [("actor-claims", "error", "subject token may_act is not an object")])

    def test_two_level_act_depth(self):
        act = {"sub": "https://service16.example.com", "act": {"sub": "https://service77.example.com"}}
        resp = a2_response(access_token=jwt(dict(A2_ISSUED, act=act)))
        self.assertEqual(self.actor(a2_pairs(), resp), [
            ("actor-claims", "info", "issued token act depth 2; only the outermost act is the current actor"),
            ("actor-claims", "warning", 'issued act.sub "https://service16.example.com" differs from the actor token sub "' + ADMIN + '"'),
        ])


class TimeTests(unittest.TestCase):
    def times(self, pairs, resp):
        return [f for f in run(pairs, resp) if f[0] == "times"]

    def test_expires_in_3000_after_both_inputs(self):
        self.assertEqual(self.times(a2_pairs(), a2_response(expires_in=3000)), [
            ("times", "info", "derived issue time T = exp - expires_in = 1441910610"),
            ("times", "warning", "T 1441910610 is later than the subject token exp 1441910060"),
            ("times", "warning", "T 1441910610 is later than the actor token exp 1441910060"),
            ("times", "info", "issued exp 1441913610 is later than the subject token exp 1441910060 (the input expiry may influence the output; it is not a bound)"),
        ])

    def test_t_before_input_nbf(self):
        pairs = a1_pairs(dict(A1_SUBJECT, nbf=1441910100))
        self.assertIn(("times", "warning", "T 1441910010 is earlier than the subject token nbf 1441910100"), self.times(pairs, a1_response()))

    def test_no_times_without_integer_exp(self):
        resp = a1_response(access_token=jwt({k: v for k, v in A1_ISSUED.items() if k != "exp"}))
        self.assertEqual(self.times(a1_pairs(), resp), [])


class RecordTests(unittest.TestCase):
    def rejects(self, data, message):
        with self.assertRaises(RecordError) as ctx:
            load_exchanges(data)
        self.assertEqual(str(ctx.exception), message)

    def test_record_errors(self):
        ok = {"id": "a", "request": "", "response": {}}
        cases = [
            (b"\xff", "file is not UTF-8"),
            (b'{"exchanges": NaN}', "invalid JSON: non-finite number NaN"),
            (b'{"exchanges": [], "exchanges": []}', 'invalid JSON: duplicate key "exchanges"'),
            (b"[" * 100000, "invalid JSON: nested too deeply"),
            (b"[" * 993, "invalid JSON: nested too deeply"),
            (b"[]", 'top level must be an object with only the key "exchanges"'),
            (b'{"exchanges": []}', '"exchanges" must be a non-empty list'),
            (json.dumps({"exchanges": [1]}).encode(), "exchange 1 is not an object"),
            (json.dumps({"exchanges": [dict(ok, extra=1)]}).encode(), 'exchange 1 has unknown key "extra"'),
            (json.dumps({"exchanges": [{"request": "", "response": {}}]}).encode(), 'exchange 1: "id" must be 1 to 64 characters from A-Z a-z 0-9 . _ : -'),
            (json.dumps({"exchanges": [ok, ok]}).encode(), 'exchange 2: duplicate id "a"'),
            (json.dumps({"exchanges": [{"id": "a", "response": {}}]}).encode(), 'exchange 1: "request" must be a string'),
            (json.dumps({"exchanges": [dict(ok, status=True)]}).encode(), 'exchange 1: "status" must be an integer from 100 to 599'),
            (json.dumps({"exchanges": [dict(ok, response=[])]}).encode(), 'exchange 1: "response" must be an object'),
        ]
        for data, message in cases:
            with self.subTest(message=message):
                self.rejects(data, message)

    def test_status_defaults_to_200(self):
        self.assertEqual(load_exchanges(b'{"exchanges": [{"id": "a", "request": "", "response": {}}]}')[0].status, 200)

    def test_brackets_inside_a_string_are_not_depth(self):
        note = '[' * 2000
        text = '{"exchanges":[{"id":"a","request":"' + note + '","response":{}}]}'
        self.assertEqual(load_exchanges(text.encode('ascii'))[0].request, note)


class CliTests(unittest.TestCase):
    def expected(self, name):
        return (SAMPLES / name).read_text(encoding="utf-8")

    def sample_run(self, name):
        code, out, err = cli_run([str(SAMPLES / name)])
        return code, out.replace(str(SAMPLES / name), "samples/" + name), err

    def test_ok_sample_exits_0(self):
        self.assertEqual(self.sample_run("ok.json"), (0, self.expected("ok.expected"), ""))

    def test_bad_sample_exits_1(self):
        self.assertEqual(self.sample_run("bad.json"), (1, self.expected("bad.expected"), ""))

    def test_broken_sample_exits_2(self):
        code, out, err = cli_run([str(SAMPLES / "broken.json")])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: ") and "invalid JSON" in err)

    def test_missing_file_exits_2(self):
        code, out, err = cli_run([str(SAMPLES / "no-such-file.json")])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.endswith(": cannot read file\n"))

    def test_usage_exits_2(self):
        for args in ([], ["--json", str(SAMPLES / "ok.json")], ["-h"]):
            with self.subTest(args=args):
                self.assertEqual(cli_run(args), (2, "", cli.USAGE + "\n"))


if __name__ == "__main__":
    unittest.main()
