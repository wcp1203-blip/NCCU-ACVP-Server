# ACVP v1 Login and JWT

Phase 4-2A adds `POST /acvp/v1/login`. Before this phase the repository had no
login endpoint at all, so the specification's mandatory submission-size
advertisement had nowhere to appear.

This phase issues tokens. It does **not** enforce them: no `/acvp/v1` route
requires an `Authorization` header yet, so every protocol resource stays
reachable unauthenticated exactly as before. `/acvp/v1` still reports
`productionReady=false`.

References:

- ACVP Protocol Specification: https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html
- ACVP documentation landing page: https://pages.nist.gov/ACVP/
- Credentials Specification for Accessing ACVP: https://github.com/usnistgov/ACVP/wiki/Credentials-Specification-for-Accessing-ACVP

## Protocol Authority

Section 7.1 leaves the authentication scheme open: "how a client is
authenticated to the server is not prescribed." What the specification does fix
is the shape of the login exchange (section 10), the required JWT claims
(section 12.3), and the submission-size advertisement (section 9). Those three
are what this phase implements.

The credential model itself - two-way TLS as the first factor and an
RFC 6238 TOTP as the second - lives in the NIST wiki credentials specification,
not in the protocol specification, and is not implemented here.

## Request

`POST /acvp/v1/login` accepts both section 10.1 forms.

Initial:

```json
[
  {"acvVersion": "1.0"},
  {"password": "acvp-demo"}
]
```

Renewal, which returns a new token carrying the expired token's subject:

```json
[
  {"acvVersion": "1.0"},
  {"password": "acvp-demo", "accessToken": "<expired jwt>"}
]
```

A renewal token is accepted only when it is genuinely this server's token that
has merely expired. A token with a bad signature, a wrong issuer, a missing
required claim, or an `alg` outside the allow-list is rejected with 401 rather
than silently downgraded to a fresh login token.

## Response

Section 10.2, with the section 9 fields always present:

```json
[
  {"acvVersion": "1.0"},
  {
    "accessToken": "<jwt>",
    "largeEndpointRequired": false,
    "sizeConstraint": -1,
    "extensions": {"localFips204Skeleton": {"productionReady": false}}
  }
]
```

Section 9 states that a server "MUST indicate whether the server requires large
submission handling and what the maxmimum value for non-large submissions is
within the Section 10 response", so both fields are unconditional. Section 10
defines `sizeConstraint` as `-1` when `largeEndpointRequired` is false, so the
two are resolved together in `app/acvp_auth/settings.py` and cannot be
configured into an inconsistent pair.

`extensions` is omitted under `?workflowProfile=strict`, which yields the bare
specification body.

## Claims

Section 12.3 requires `iss`, `nbf`, `exp`, and `iat`. Issued tokens carry those
four plus `sub`, and decoding requires all four to be present with a matching
issuer.

Two deliberate departures:

- Section 12.3 shows an unsecured `{"alg": "none"}` JWT as a permitted form.
  This server refuses it: `algorithms` is an allow-list holding only the
  configured algorithm.
- `sub` is a private convention (`session:{id}` for per-test-session tokens,
  per section 12.16.2.2). The specification does not define how a session token
  is bound to its session.

The optional `pkey` claim of section 12.3, which carries the key for
`encryptAtRest` (section 12.16.2), is not issued.

## Configuration

All settings are read from the environment on each call, matching
`app/genval/settings.py`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ACVP_JWT_SECRET` | local placeholder | HS256 signing key |
| `ACVP_JWT_ALGORITHM` | `HS256` | Signing algorithm; also the decode allow-list |
| `ACVP_JWT_ISSUER` | `acvp-server` | `iss` claim, verified on decode |
| `ACVP_JWT_EXPIRE_SECONDS` | `1800` | Token lifetime; section 12.3.2 leaves the length out of scope |
| `ACVP_LOGIN_PASSWORD` | `acvp-demo` | The static credential |
| `ACVP_LARGE_ENDPOINT_REQUIRED` | `false` | Section 9 advertisement |
| `ACVP_SIZE_CONSTRAINT` | unset | Required, positive, when the above is true |
| `ACVP_AUTH_ENV` | `dev` | `production` refuses placeholder or short signing keys |

## Errors

Errors use the repository's ACVP error object from
`app/acvp_protocol/errors.py` (`error.code`, `error.message`, `error.path`,
`error.requestId`, `X-Request-ID`), not FastAPI's `detail` field.

| Condition | Status | Code |
| --- | --- | --- |
| Payload is not the two-element array | 400 | `INVALID_ACVP_ENVELOPE` |
| `acvVersion` is not `1.0` | 400 | `UNSUPPORTED_ACVP_VERSION` |
| `password` missing or not a string | 400 | `INVALID_REQUEST` |
| `accessToken` is an array | 400 | `INVALID_REQUEST` |
| Wrong password | 401 | `INVALID_CREDENTIALS` |
| Renewal token unusable | 401 | `INVALID_ACCESS_TOKEN` |
| `ACVP_LARGE_ENDPOINT_REQUIRED=true` without a size constraint | 500 | `AUTH_CONFIGURATION_ERROR` |

Section 12.3.2 requires 401 for access with an expired JWT. The specification
does not define a status for a missing token, and this phase does not gate any
route on one.

## Not in this phase

- Enforcement: no route requires the token.
- TOTP second factor and mTLS first factor.
- Section 10.3 `/login/refresh` multi-token refresh (specification says MAY).
- The `pkey` claim and `encryptAtRest`.
- Section 13 large submission endpoint.
- Replacing the static password with per-client credentials.
