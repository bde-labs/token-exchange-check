# token-exchange-check

Check saved OAuth 2.0 Token Exchange (RFC 8693) records, such as an AI agent acting for a user, against the RFC's own rules without contacting any server.

[![Checks](https://github.com/bde-labs/token-exchange-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/token-exchange-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/token-exchange-check token-exchange-check exchanges.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/token-exchange-check
token-exchange-check exchanges.json

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/token-exchange-check.git && cd token-exchange-check
python3 -B -m token_exchange_check samples/ok.json
python3 -B -m token_exchange_check samples/bad.json
bash check
```

Output of `python3 -B -m token_exchange_check samples/ok.json` (exit code 0):

```text
samples/ok.json:a1-impersonation times info: derived issue time T = exp - expires_in = 1441910010
samples/ok.json:a1-impersonation times info: the subject token has 590 seconds left at T
samples/ok.json:a1-impersonation times info: issued exp 1441913610 is later than the subject token exp 1441910600 (the input expiry may influence the output; it is not a bound)
samples/ok.json:a2-delegation actor-claims info: issued token act depth 1; only the outermost act is the current actor
samples/ok.json:a2-delegation times info: derived issue time T = exp - expires_in = 1441910010
samples/ok.json:a2-delegation times info: the subject token has 50 seconds left at T
samples/ok.json:a2-delegation times info: the actor token has 50 seconds left at T
samples/ok.json:a2-delegation times info: issued exp 1441913610 is later than the subject token exp 1441910060 (the input expiry may influence the output; it is not a bound)
samples/ok.json:fig3-time request info: subject_token is opaque (not a readable JWT); its claims are not checked
samples/ok.json:fig3-time times info: issued exp - iat equals expires_in 60
samples/ok.json:fig3-time times info: derived issue time T = exp - expires_in = 1441917533
summary: files=1 exchanges=3 error=0 warning=0 info=11
not verified offline: signatures, keys, token validity, authorization policy
```

An offline checker for made-up saved records of an OAuth 2.0 Token Exchange (RFC 8693). One party trades a token for another, often so an AI agent can act for a user. The tool reads the saved request and response and names what breaks the RFC's own rules.

**Engineering demo on made-up records.** It never verifies a signature, never fetches a key, never contacts an authorization server and never runs a token. Claims are read, never trusted. A clean result is not an authorization decision: a record that passes can still be abusive, and the authorization server's policy decides what is allowed.

## Usage

```
python3 -B -m token_exchange_check FILE...
```

Each file is JSON: `{"exchanges": [ ... ]}`. Each exchange has exactly these keys:

- `id`: 1 to 64 characters from `A-Z a-z 0-9 . _ : -`, unique in the file.
- `request`: the `application/x-www-form-urlencoded` body as one string.
- `status`: an integer from 100 to 599 (default 200).
- `response`: the JSON object the server returned.

Output is one line per finding, `<file>:<id> <check> <severity>: <message>`, then a `summary:` line and the line `not verified offline: signatures, keys, token validity, authorization policy`.

Exit codes: 0 when no finding is an `error`; 1 when at least one is; 2 for a usage error, an unreadable file or an invalid record file (nothing on stdout, a message on stderr).

A token with three dot-separated base64url parts whose first two parts decode to JSON objects is read as a JWT (header and claims only). Any other token is opaque and gets one `info` line.

## Checks

- `request` (RFC 8693 section 2.1, RFC 6749 sections 3.2 and 3.3): the body may hold only `A-Z a-z 0-9 - . _ ~ * % + = &`; every pair needs `=`, a name and valid percent escapes. Empty values count as omitted. `grant_type` must be the token-exchange URN; `subject_token` and `subject_token_type` are required; `actor_token_type` goes with `actor_token` and never alone; only `resource` and `audience` may repeat; token types must be URIs (other URIs than the six the RFC lists are `info`); `resource` must be an absolute URI with no fragment; `scope` must follow the RFC 6749 scope syntax.
- `response` (RFC 8693 sections 2.2.1 and 2.2.2, RFC 6749 section 5.2): for status 200, `access_token`, `issued_token_type` and `token_type` must be non-empty strings; `issued_token_type` must be a URI; `expires_in` must be a positive integer (a string is a `warning`, absent is `info`); `token_type` `N_A` with an access-token type is a `warning`; `scope` must follow the syntax and may be left out only when it equals the requested scope. Other statuses must be 400 or 401 with a string `error`.
- `actor-claims` (RFC 8693 sections 4.1 and 4.4): `act` and `may_act` must be objects; `exp`, `nbf` and `aud` inside them are not meaningful; the depth of the issued `act`; an `act` with no `actor_token`; an `actor_token` with no `act`; the issued `act.sub` against the actor token's `sub`; the subject's `may_act` members against the actor token.
- `times`: when `expires_in` is a positive integer and the issued JWT has an integer `exp`: `exp - iat` against `expires_in`, the derived issue time T = `exp - expires_in`, T against each input token's `exp` and `nbf`, and the issued `exp` against the subject token's `exp`.

## Limits

- Not checked: signatures, keys, token validity, client authentication, introspection, DPoP or mTLS binding, refresh tokens, SAML content and any live exchange.
- Later profiles may add claims or token types; other URIs are reported as `info`.
- `expires_in` and a left-out `scope` cannot be cross-checked for opaque tokens.
- Status 401 is accepted with any listed error code; RFC 6749 section 5.2 ties 401 to failed client authentication, which is not modelled.

## Tests

`bash check` runs the unit tests and the CLI on `samples/` offline, with the standard library only, and writes no files. `samples/ok.json` holds records built from the claim values in RFC 8693 Appendix A.1 and A.2 and a Figure 3 shaped record; every token is a made-up unsigned token.

## Sources

- RFC 8693, OAuth 2.0 Token Exchange: https://www.rfc-editor.org/rfc/rfc8693
- RFC 6749, The OAuth 2.0 Authorization Framework: https://www.rfc-editor.org/rfc/rfc6749

## Contributing

Bug reports and ideas are welcome. Open an issue at https://github.com/bde-labs/token-exchange-check/issues or start a thread at https://github.com/bde-labs/token-exchange-check/discussions. Run `bash check` before you send a pull request.
