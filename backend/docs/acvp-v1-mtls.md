# ACVP v1 mutual TLS

Phase 4-2B adds mutual TLS as the first authentication factor: a reverse proxy
terminates TLS and verifies the client certificate, and the backend turns that
verified certificate into a client identity.

mTLS is **disabled by default** (`ACVP_MTLS_ENABLED=false`), so an existing
local checkout behaves exactly as before. Nothing in `/acvp/v1` requires the
JWT issued by `POST /acvp/v1/login` yet; see
[acvp-v1-login-jwt.md](acvp-v1-login-jwt.md).

References:

- ACVP Protocol Specification: https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html
- Credentials Specification for Accessing ACVP: https://github.com/usnistgov/ACVP/wiki/Credentials-Specification-for-Accessing-ACVP

## Protocol Authority

Unlike the rest of the authentication story, mutual TLS is a specification
requirement, not only a NIST deployment convention. Section 4.2:

> A validation authority **SHALL** use a combination of HTTPS [RFC7230],
> TLS 1.2 [RFC5246] or greater and mutual authentication. Therefore a client
> that expects to be used with a validation authority SHALL have the same
> requirements. A server, proxy or client developed for the purposes of
> **internal organizational testing only MAY** choose not to include some of
> those features.

Section 7.1's "how a client is authenticated to the server is not prescribed"
concerns the authentication *scheme* layered above TLS, and does not relax
section 4.2.

The credentials specification adds the identity requirement:

> The NIST ACVTS server links a client ID to a successful first-factor
> authentication upon completing the two-way TLS handshake for the just
> established session with the client ID corresponding to the client
> certificate used in the handshake.

and the transport floor:

> The TLS protocols used for authentication shall be version 1.2 or higher.
> The cipher-suites chosen for each TLS session shall use Federal Information
> Processing Standard (FIPS)-approved and validated algorithm primitives.

Note that the "ACV Proxy" of section 5.3 is a different thing entirely: it sits
at the vendor premise, between the ACV server and a client whose device cannot
speak TLS. The nginx deployment here is an ordinary reverse proxy in front of
the server and is a deployment choice, not that architecture.

## Header contract

nginx verifies the certificate and forwards the outcome
(`deploy/nginx.conf`):

| Header | nginx source | Purpose |
| --- | --- | --- |
| `X-Proxy-Secret` | literal, matches `ACVP_PROXY_SECRET` | Proves the request came through the proxy |
| `X-Client-Verify` | `$ssl_client_verify` | `SUCCESS` \| `FAILED` \| `NONE` |
| `X-Client-Cert` | `$ssl_client_escaped_cert` | The certificate, URL-encoded PEM |
| `X-Client-DN` | `$ssl_client_s_dn` | Audit records only |

The shared secret is checked first and on its own. Without it, anything able to
reach uvicorn on `:8000` could set `X-Client-Verify: SUCCESS` and walk in, which
would make the section 4.2 requirement decorative. A request that fails this
check is refused before the certificate headers are read at all.

`ACVP_MTLS_ENABLED=true` without a real `ACVP_PROXY_SECRET` refuses to start.
`ACVP_MTLS_EXEMPT_PATHS` cannot exempt anything under `/acvp/`.

## Client identity

The identity is the **SHA-256 fingerprint of the DER certificate**, uppercase
hex - the same value as:

```
openssl x509 -in client.crt -noout -fingerprint -sha256
```

It is exposed to routes as `request.state.client_fingerprint`.

A subject DN is deliberately *not* the identity. Comparing DNs safely requires
RFC 4514 normalisation, and bounding a DN's length to keep it out of log-line
abuse makes two distinct certificates collide at the truncation point. The DN is
kept only as `request.state.client_dn`, stripped of non-printable characters and
truncated, for audit records.

`POST /acvp/v1/login` is not exempt: the credentials specification makes
first-factor success "a prerequisite for performing the second factor
authentication with TOTP", and the login endpoint is where that second factor
will be presented.

## Errors

Refusals use the repository ACVP error object, enveloped. Middleware runs
outside routing, so it produces the final `[{"acvVersion": "1.0"}, body]` shape
itself rather than relying on the route-layer wrapper.

| Condition | Status | Code |
| --- | --- | --- |
| Proxy secret missing or wrong | 403 | `DIRECT_ACCESS_DENIED` |
| `X-Client-Verify` is not `SUCCESS` | 403 | `CLIENT_CERTIFICATE_REQUIRED` |
| Verified but no certificate forwarded | 403 | `CLIENT_CERTIFICATE_REQUIRED` |
| Certificate is not parseable PEM | 403 | `CLIENT_CERTIFICATE_INVALID` |
| mTLS enabled without a proxy secret | 500 | `AUTH_CONFIGURATION_ERROR` |

In a correct deployment a client with no certificate never reaches these codes:
`ssl_verify_client on` fails the TLS handshake first. They cover the proxy
misconfigured, bypassed, or lying.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ACVP_MTLS_ENABLED` | `false` | Enforce the client certificate |
| `ACVP_PROXY_SECRET` | unset | Shared secret with nginx; required, >= 16 chars, when enabled |
| `ACVP_MTLS_EXEMPT_PATHS` | `/api/health` | Comma separated; may not contain `/acvp/` paths |

## Running it locally

```bash
deploy/generate-test-certs.sh                 # writes deploy/certs/
export ACVP_MTLS_ENABLED=true
export ACVP_PROXY_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

Put the same secret in `deploy/nginx.conf` (`X-Proxy-Secret`), point nginx at
`deploy/certs/`, and start uvicorn on `:8000`. Then:

```bash
curl --cacert deploy/certs/ca.crt \
     --cert deploy/certs/client.crt --key deploy/certs/client.key \
     https://localhost/acvp/v1/version
```

`deploy/nginx.conf` has **not** been exercised against a running nginx in this
repository; the middleware side is covered by
`backend/tests/test_acvp_v1_mtls.py`, which drives the header contract directly.

## Not in this phase

- TOTP second factor; the certificate identity exists but nothing consumes it yet.
- Binding the identity into the JWT `sub`, or any per-client credential store.
- NTP synchronisation with `time.nist.gov`, which the credentials specification
  requires of the server and which TOTP will depend on.
- Certificate revocation checking (CRL/OCSP).
- Enforcing the issued JWT on any route.
