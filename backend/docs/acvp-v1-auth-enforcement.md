# ACVP v1 access token enforcement

Phase 4-2D makes `/acvp/v1` resources require the access token that
`POST /acvp/v1/login` issues, and gives each test session its own token as
section 12.16.2.2 requires.

Enforcement is **off by default** (`ACVP_AUTH_ENABLED=false`). Turning it on
makes every protocol resource require a Bearer token, which the frontend and
the IUT test scripts do not send yet.

References:

- ACVP Protocol Specification: https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html
- [acvp-v1-login-jwt.md](acvp-v1-login-jwt.md), [acvp-v1-mtls.md](acvp-v1-mtls.md), [acvp-v1-totp.md](acvp-v1-totp.md)

## Two levels of token

Section 12.3.1 defines how a token travels:

> In order to access any resource which requires authorization a client must
> supply the JWT as an `Authorization` header value as a `Bearer` token.

Section 12.16.2.2 then defines a second, narrower token:

> accessToken is a [RFC7519] which MUST be supplied as described in
> Section 12.3 in order to access the Test Session.

So a login token is not enough to reach a test session. This server expresses
the binding with a `sub` claim of `session:{testSessionId}`; the specification
requires the binding but does not say how to represent it, so the convention is
private to this server.

| Resource | Required token |
| --- | --- |
| `POST /acvp/v1/login` | none - it is the way in |
| `/acvp/v1/version`, `/algorithms`, `/testSessions` | any valid token |
| `/acvp/v1/testSessions/{sessionId}/...` | that session's own token |
| `/acvp/v1/vectorSets/{vectorSetId}/...` | the token of the session owning it |

The last row matters: those flat routes are local compatibility aliases for the
canonical nested ones, and would otherwise be a way around the scoping the
nested routes enforce. The dependency looks up which session owns the vector
set and requires that session's token.

An unknown vector set still requires a valid token but is not scope-checked, so
authorization never reveals which identifiers exist; the route returns its own
404.

## Errors

| Condition | Status | Code |
| --- | --- | --- |
| No `Authorization: Bearer` header | 401 | `MISSING_ACCESS_TOKEN` |
| Token malformed, wrong signature, wrong issuer, missing a required claim | 401 | `INVALID_ACCESS_TOKEN` |
| Expired token | 401 | `INVALID_ACCESS_TOKEN` |
| Valid token, wrong session | 403 | `FORBIDDEN_ACCESS_TOKEN` |

Section 12.3.2 requires 401 for an expired JWT. The specification does not
define a status for a missing token or for a token scoped to another session;
401 and 403 follow ordinary HTTP semantics.

A FastAPI dependency can only report failure by raising, and a bare
`HTTPException` would lose the ACVP error code, so the dependencies raise
`AcvpProtocolError` and `app/main.py` renders it through the usual
`acvp_error_response`. That class already existed in
`acvp_protocol/errors.py` with no handler; this phase gives it one.

## Test session response

`POST /acvp/v1/testSessions` now returns two fields it was missing:

```json
{
  "testSessionId": "...",
  "accessToken": "<jwt scoped to this session>",
  "encryptAtRest": false,
  "...": "..."
}
```

`encryptAtRest` is reported rather than omitted because section 12.16.2.1
defines `false` as its default. A request asking for `true` is **refused** with
400 `UNSUPPORTED_ENCRYPT_AT_REST` rather than ignored: this server stores
sessions in plain SQLite, and accepting the flag would tell a client its data
was encrypted when it was not. Supporting it properly needs the section 12.3
`pkey` claim and storage-layer encryption, neither of which exists here.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ACVP_AUTH_ENABLED` | `false` | Require a Bearer token on `/acvp/v1` resources |

The three factors are independent switches, and each can be turned on alone:

```bash
export ACVP_AUTH_ENABLED=true     # JWT on protocol resources
export ACVP_MTLS_ENABLED=true     # first factor
export ACVP_TOTP_ENABLED=true     # second factor (requires mTLS)
```

With all three on, a request is refused at the first layer that rejects it:
no client certificate gives 403 before routing, a missing token gives 401, and
a login token on a session resource gives 403.

## Client impact

Any client that talks to `/acvp/v1` needs to, in order:

1. `POST /acvp/v1/login` and keep `accessToken` from the response body.
2. Send `Authorization: Bearer <token>` on every subsequent request.
3. Keep the **per-session** `accessToken` returned by
   `POST /acvp/v1/testSessions` and use it for that session's resources.
4. On 401, renew through the section 10.1 renewal form rather than logging in
   afresh, so session tokens keep their subject.

The browser frontend can do all four. It cannot practically do mTLS - `fetch`
cannot attach a client certificate, that comes from the OS certificate store -
and must never hold a TOTP seed, which would be readable by anyone who opens
developer tools. Those two factors are for programmatic clients.

## Not in this phase

- Updating `frontend/` and `IUT-tests/` to send tokens.
- Turning enforcement on by default.
- Recording the mTLS certificate identity in the token subject.
- Section 10.3 `/login/refresh` multi-token renewal.
