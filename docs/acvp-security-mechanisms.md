# ACVP Security Mechanisms

The security mechanisms ACVP defines, what this auth layer implements of them,
and how a server can adopt them one at a time.

Each mechanism is independently switchable: a server can take the login
endpoint without taking mTLS, or mTLS without TOTP. Nothing here is
all-or-nothing, because neither specification requires it to be. Adoption can
therefore start with the one mechanism that is not optional — the per-session
access token — and stop there.

Every mechanism below is tagged with the document that defines it, **[P]** for
the protocol specification and **[C]** for the credentials specification. The
tag is not decoration: the two documents bind different things, and which one a
mechanism comes from decides whether this server has to implement it.

References:

- **[P]** ACVP Protocol Specification: https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html
- **[C]** Credentials Specification for Accessing ACVP: https://github.com/usnistgov/ACVP/wiki/Credentials-Specification-for-Accessing-ACVP
- ACVP documentation landing page: https://pages.nist.gov/ACVP/
- Protocol specification source: https://github.com/usnistgov/ACVP (`src/protocol/sections/`)

Section numbers are the rendered specification's, which run one higher than the
`.adoc` filenames in the source repository.

Implementation detail lives in `backend/docs/`:
[acvp-v1-login-jwt.md](../backend/docs/acvp-v1-login-jwt.md),
[acvp-v1-mtls.md](../backend/docs/acvp-v1-mtls.md),
[acvp-v1-totp.md](../backend/docs/acvp-v1-totp.md),
[acvp-v1-auth-enforcement.md](../backend/docs/acvp-v1-auth-enforcement.md).

## The Two Documents

Both are official NIST material. They are not two halves of one specification.

| | **[P]** Protocol Specification | **[C]** Credentials Specification |
|---|---|---|
| Where | `pages.nist.gov/ACVP`, Metanorma document | `usnistgov/ACVP` wiki page |
| Binds | any server implementing ACVP | a client connecting to NIST's own demo and production ACVTS |
| Covers | TLS, authentication in general, `/login`, JWT claims and lifetime, per-session access tokens | the credentials NIST issues: a client certificate and a one-time password |
| On TOTP | never mentions it; the string does not appear in the document | defines every parameter, each as a *shall* |
| Obtained by | reading it | "completing a successful National Voluntary Laboratory Accreditation Program (NVLAP) accreditation" |
| Failing to follow it means | not conforming to ACVP | not being able to reach NIST's servers |

Section 7.1 **[P]** is the hinge between them. It declines to prescribe an
authentication scheme and says the choice "should be agreed upon between the
client and server owning entities including the servers owned by the validation
authorities". The credentials specification is that agreement, written down by
NIST for its own server. It is the reference instantiation of section 7.1, not
an extension of the protocol.

That is why a **[C]** mechanism can be simultaneously mandatory and irrelevant.
Its parameters are *shall*s, so an implementation that deviates interoperates
with nothing. But the obligation attaches to reaching NIST's deployment, which
is a thing this server may simply never do.

## What the Protocol Specification Requires

Every row here is **[P]**.

| Requirement | Level | Section |
|---|---|---|
| HTTPS and TLS 1.2 or greater | *RECOMMENDED* | 7 |
| An authentication scheme | *RECOMMENDED*, and explicitly not prescribed | 7.1 |
| HTTPS, TLS 1.2 or greater, and mutual authentication | *SHALL*, for a validation authority only | 4.2 |
| JWT claims `iss`, `nbf`, `exp`, `iat` | required | 12.3 |
| `pkey` claim, carrying the server's database encryption key | optional private claim | 12.3 |
| JWT secured with HS256 "or one of the other secure values" | if desired | 12.3 |
| Access token *SHALL* expire | *SHALL* | 12.3.2 |
| Access with an expired JWT *SHALL* return 401 | *SHALL* | 12.3.2 |
| JWT supplied as an `Authorization` header `Bearer` value | must | 12.3.1 |
| `POST /login`, initial and renewal forms | descriptive | 10.1, 10.2 |
| `POST /login/refresh`, request order preserved | *MAY* | 10.3 |
| Test session response carries an `accessToken` which *MUST* be supplied to access that session | *MUST* | 12.16.2.2 |
| A large-submission `url` may carry its own `accessToken` | optional for the server; clients *MUST* use it when present | 13 |
| `encryptAtRest` on session creation, default `false` | optional | 12.16.2.1 |

Two rows are worth reading twice.

Section 4.2 says a "validation authority *SHALL* use a combination of HTTPS,
TLS 1.2 or greater and mutual authentication", and adds that a server "developed
for the purposes of internal organizational testing only *MAY* choose not to
include some of those features". Quoting the *SHALL* without its condition
overstates it.

Section 7.1 says the authentication "can be as weak as basic HTTP
authentication or as strong as TLS mutual certificate authentication", and that
"how a client is authenticated to the server is not prescribed". That is why
every mechanism below is optional and defaults to off.

## What the Credentials Specification Requires

Every row here is **[C]**. It describes two factors, in order.

| Requirement | Level |
|---|---|
| First factor: a client certificate, verified in a two-way TLS handshake, which establishes the client ID | *shall* |
| Second factor: a TOTP submitted to the login endpoint | *shall* |
| First-factor success is a prerequisite for the second factor | *shall* |
| TOTP algorithm, digits, time step and T0 fixed to the values in [TOTP](#totp) | *shall* |
| A partner obtains a Base64 client TOTP key on completing NVLAP accreditation | *shall* |

The protocol specification defines only a `password` field on `/login`
(section 10.1) and says nothing about what goes in it. NIST's deployment puts
the TOTP there. That is the entire mechanical link between the two documents.

## Sub-Feature Menu

| Sub-feature | Src | Level | Setting | Implemented |
|---|---|---|---|---|
| `POST /login`, password to JWT | P | descriptive | `ACVP_LOGIN_PASSWORD` | yes |
| JWT with the four required claims, HS256, expiry | P | required, *SHALL* | `ACVP_JWT_SECRET`, `ACVP_JWT_ISSUER`, `ACVP_JWT_EXPIRE_SECONDS`, `ACVP_JWT_ALGORITHM` | yes |
| Renewal form, password plus expired token | P | descriptive | - | yes |
| `largeEndpointRequired` and `sizeConstraint` | P | required shape | `ACVP_LARGE_ENDPOINT_REQUIRED`, `ACVP_SIZE_CONSTRAINT` | yes |
| Bearer enforcement on protocol resources | P | must | `ACVP_AUTH_ENABLED` | yes |
| Per-session access token | P | ***MUST*** | `ACVP_AUTH_ENABLED` | yes |
| mTLS as the first factor | P, C | *SHALL* for a validation authority; *shall* for ACVTS access | `ACVP_MTLS_ENABLED`, `ACVP_PROXY_SECRET`, `ACVP_MTLS_EXEMPT_PATHS` | yes |
| TOTP as the second factor | C | *shall*; absent from the protocol | `ACVP_TOTP_ENABLED`, `ACVP_TOTP_SEEDS` | yes |
| `POST /login/refresh` multi-refresh | P | *MAY* | - | no |
| `POST /large` submission url, optionally single-use and separately tokened | P | *MUST* only past the advertised `sizeConstraint`; the url's token and single use are the server's choice | - | no |
| `pkey` claim and `encryptAtRest` | P | optional | - | no, refused |
| Basic HTTP or another weak scheme | P | permitted by 7.1 | - | no |

Everything defaults to off. `ACVP_AUTH_ENABLED=false` is the shipped default
because the frontend and the IUT harnesses do not send tokens; enabling it
requires updating both.

The row in bold is the only one that is not optional. Section 12.16.2.2 is a
*MUST* binding every ACVP server, so a test session creation response that
carries no `accessToken` does not conform, whatever else the server does.

## Which of These a Server Actually Needs

Adopting all three layers is not the goal. The obligation differs per layer,
and two of the three are conditional on a positioning decision.

| Layer | Obligation |
|---|---|
| JWT and per-session access token | **Required.** Section 12.16.2.2 **[P]** is a *MUST* on any ACVP server, independent of deployment, validation-authority status, or any connection to NIST. Adopt this one regardless. |
| mTLS | **Conditional.** The section 4.2 **[P]** *SHALL* binds a validation authority. A server that is not connected to an external validation authority, and issues no certificate or validation ID, is not reached by that *SHALL*. Worth enabling if that positioning changes. |
| TOTP | **Not required.** The credentials specification **[C]** binds a *client* connecting to NIST's ACVTS, and an ACVP server is not that client. TOTP matters only in the reverse direction: accepting clients that already hold NIST-issued credentials, that is, standing in for ACVTS. That is an interoperability goal, not a conformance obligation. |

Having no authentication at all is not itself a violation, because section 7.1
**[P]** is only *RECOMMENDED*. The violation is the missing per-session
`accessToken`, which is why the first layer is the one to adopt first.

## Login and JWT

**[P]** `POST /acvp/v1/login` accepts both section 10.1 forms and returns the
section 10.2 response with the section 9 size fields always present. Supplying
an `accessToken` alongside the password is the renewal form: the claims of the
old token are carried into a fresh one, which is the point of the form. An
expired token is accepted for renewal, since refusing it would leave the form
with no purpose. A token with a bad signature, a wrong issuer, a missing
required claim, or an `alg` outside the allow-list is rejected with 401 rather
than silently downgraded to a fresh login token.

Tokens carry `iss`, `nbf`, `exp`, `iat` and a `sub`. Verification requires all
four and pins the issuer.

## Three Levels of Token

**[P]** The specification narrows the token as a client moves inward. The first
two levels are required; the third exists only if a server chooses to issue it.

Section 12.3.1 defines the login token. Section 12.16.2.2 defines a second,
narrower one: "accessToken is a [RFC7519] which *MUST* be supplied as described
in Section 12.3 in order to access the Test Session." Section 13 allows a third,
scoped to a single large submission — "an optional JWT, that if provided,
clients *MUST* use when accessing the `url`. If not provided, clients *MUST* use
their current `accessToken` when accessing the `url`." Issuing it is the
server's choice; the obligation falls on the client to use it when it is there.
The url may also be single-use, again at the server's discretion: "the URI *MAY*
be a one-time use URI and clients *SHOULD* only attempt to use this URI once
regardless of success or failure".

| Level | Resource | Required token |
|---|---|---|
| 1 | `POST /acvp/v1/login` | none, it is the way in |
| 1 | `/acvp/v1/version`, `/algorithms`, `/testSessions` | any valid token |
| 2 | `/acvp/v1/testSessions/{sessionId}/...` | that session's own token |
| 2 | `/acvp/v1/vectorSets/{vectorSetId}/...` | the token of the session owning it |
| 3 | a large-submission `url` from `POST /large` | that url's own token if the server issued one, otherwise the session token |

Levels 1 and 2 are implemented. Level 3 does not arise, because `/large` is not
implemented: section 13 makes that endpoint mandatory only for a response
exceeding the `sizeConstraint` advertised at login, and this server advertises
`largeEndpointRequired: false` with a `sizeConstraint` of `-1`, so no submission
ever qualifies.

The level-2 binding is expressed as a `sub` claim of `session:{testSessionId}`.
The specification requires the binding but does not say how to represent it, so
the convention is private to this server.

The second level-2 row is the one that is easy to miss. The flat vector set
routes are local compatibility aliases for the canonical nested ones, and
without an owner lookup they would be a way around the scoping the nested routes
enforce.

| Condition | Status | Code |
|---|---|---|
| No `Authorization: Bearer` header | 401 | `MISSING_ACCESS_TOKEN` |
| Malformed, wrong signature, wrong issuer, missing claim, or expired | 401 | `INVALID_ACCESS_TOKEN` |
| Valid token, wrong session | 403 | `FORBIDDEN_ACCESS_TOKEN` |

Section 12.3.2 requires 401 for an expired JWT. The specification does not
define a status for a missing token or for a token scoped to another session;
401 and 403 follow ordinary HTTP semantics.

## mTLS

**[P]** for the requirement, **[C]** for the client-identity model.

TLS is terminated in front of the application by a reverse proxy, which
verifies the client certificate and forwards the verification result plus the
certificate's SHA-256 fingerprint. The identity is taken from the fingerprint
rather than from a distinguished name, which can be truncated or spoofed
through a header. A shared secret proves the request came through that proxy,
so a request reaching uvicorn directly is refused with `DIRECT_ACCESS_DENIED`
and binding to the port is not a bypass. `/acvp/v1/login` is deliberately not
exempt.

## TOTP

Every parameter below is a *shall* in the credentials specification **[C]**.

| Parameter | Value |
|---|---|
| Algorithm | HMAC-SHA-256 |
| Digits | 8, leading zeros preserved |
| Step | 30 seconds |
| T0 | 0 |
| Drift accepted | one step either side |
| Minimum seed | 20 bytes; RFC 4226 section 7.5 recommends 160 bits and NIST issues 24 |

Seeds are keyed by client certificate SHA-256 fingerprint with no shared
fallback entry, so a code proves which client sent it. A shared fallback seed
would destroy that property: any holder of a valid certificate could use it.
Enabling TOTP without mTLS is refused at startup, because the credentials
specification makes first-factor success a prerequisite and a second factor with
no first factor is only a password. Single use is claimed in SQLite rather than
in process memory, so a code cannot be spent once per uvicorn worker. Host clock
synchronisation is a deployment task, not server code.

## Multi-Refresh

**[P]** Section 10.3 is a *MAY* and is not implemented. `POST /acvp/v1/login`
renews a single token; an array `accessToken` is rejected with a message naming
the missing endpoint rather than silently renewing the first element. It is
worth adding once a client runs concurrent test sessions, since the value is
proportional to the session count.

## pkey and encryptAtRest

**[P]** Section 12.3 makes `pkey` "an optional private claim used to pass the
key used for encrypting the database at the server", and section 12.16.2.1 ties
`encryptAtRest` to it. This server stores sessions in plain SQLite, so
`encryptAtRest: true` is rejected with `UNSUPPORTED_ENCRYPT_AT_REST` and the
session response reports `encryptAtRest: false` rather than omitting it.
Accepting the flag and ignoring it would tell a client its data is protected
when it is not.

Implementing this means encrypting session storage first. The claim is the easy
half.

## Weaker Schemes

**[P]** Section 7.1 permits Basic HTTP authentication. No such scheme is
implemented; this layer goes straight to JWT.

The distinction that matters is not weak versus strong but present versus
absent. A server with no scheme at all satisfies neither branch of section 7.1.
That is not a violation, because the section is only *RECOMMENDED* — but it
leaves every protocol resource reachable unauthenticated, and it does not
discharge the separate section 12.16.2.2 *MUST*.

## Stricter Than the Specification

| Behaviour | Specification | This layer |
|---|---|---|
| `{"alg": "none"}` | **[P]** shown as a valid unsigned JWT form; securing the token is "if desired" | refused, decoding uses a single-algorithm allow-list |
| Placeholder secrets | not addressed by either document | refused when `ACVP_AUTH_ENV` declares production, along with JWT secrets under 32 characters and proxy secrets under 16 |
| `encryptAtRest: true` | **[P]** optional feature | refused rather than ignored |

The first is the one to raise with any client author. An unsigned JWT is
trivially forgeable, so the permission is not one worth exercising, but a client
that sends one here will be rejected where the specification says it need not
be.

## Integration Surface

The mechanisms live in `backend/app/acvp_auth/` and reach the rest of the
server in four places. Keeping that number small is what makes them adoptable.

| File | What it needs |
|---|---|
| `app/main.py` | the mTLS middleware registered ahead of CORS, and an `AcvpProtocolError` handler so a dependency failure keeps its ACVP error code |
| `app/acvp_protocol/routes.py` | `/login` mounted and the token dependencies attached |
| `app/acvp_protocol/service.py` | `accessToken` on the test session creation response, and `encryptAtRest` refused |
| `requirements.txt` | `pyjwt`, `httpx` |

CORS stays the outer layer so that a browser client still receives CORS headers
on an mTLS refusal, and a preflight `OPTIONS` is answered before certificate
checking.

## Verification

```
pytest tests/test_acvp_v1_login.py tests/test_acvp_v1_mtls.py \
       tests/test_acvp_v1_totp.py tests/test_acvp_v1_auth_enforcement.py
101 passed
```

| Sub-feature | Test file |
|---|---|
| Login, JWT claims, renewal, size advertisement | `test_acvp_v1_login.py` |
| mTLS enforcement, proxy-secret binding, direct-access refusal | `test_acvp_v1_mtls.py` |
| TOTP parameters against the RFC 6238 SHA-256 vectors, drift, single use | `test_acvp_v1_totp.py` |
| Bearer enforcement, per-session scoping, flat-alias owner lookup | `test_acvp_v1_auth_enforcement.py` |
