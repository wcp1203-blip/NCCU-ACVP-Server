# ACVP v1 TOTP second factor

Phase 4-2C adds the RFC 6238 TOTP second factor. When enabled, the `password`
field of the section 10.1 login request carries a freshly generated code
instead of a static secret.

TOTP is **disabled by default**, and enabling it requires mTLS
(see [acvp-v1-mtls.md](acvp-v1-mtls.md)).

References:

- Credentials Specification for Accessing ACVP: https://github.com/usnistgov/ACVP/wiki/Credentials-Specification-for-Accessing-ACVP
- RFC 6238 (TOTP), RFC 4226 (HOTP)
- ACVP Protocol Specification: https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html

## Protocol Authority

The protocol specification does not mention TOTP. Searching the full text for
`totp`, `two-factor`, `second factor` and `seed` returns nothing; the three
occurrences of "one-time" all concern vector sets being single-use. Section 7.1
is explicit that "how a client is authenticated to the server is not
prescribed".

Every requirement below therefore comes from the NIST credentials
specification, which describes what NIST's own ACVTS deployment demands. This
repository implements the same credential model rather than inventing one.

## Parameters

All four are fixed by the credentials specification, and none is configurable:

| Parameter | Value | Specification text |
| --- | --- | --- |
| Hash | HMAC-SHA-256 | "HMAC-SHA-256 based on SHA-256 shall be used in this implementation" |
| Digits | 8, leading zeros preserved | "shall be 8 digits. Note that any leading zeros in the TOTP value shall be preserved up to the 8-digit length" |
| Time step | 30 seconds | "The time step (or X as specified in RFC 6238) shall be 30 seconds" |
| T0 | 0 | "The T0 (time) offset from UNIX time shall be zero" |

Codes are produced and compared as strings, never as integers, so a code
beginning with a zero keeps its full width.

Correctness is pinned to the RFC 6238 Appendix B SHA-256 vectors in
`backend/tests/test_acvp_v1_totp.py`.

## Acceptance window and single use

One step either side of the current one is accepted:

> there is the option on the part of the server to allow a "window," checking
> OTP values a specified number of steps either forward or backward from the
> current step, to handle both network delays and possible clock skew ...
> likely one step backward and forward

Every window in range is always evaluated, and comparison is constant time, so
a failed check does not reveal through timing which window, if any, matched.

An accepted code cannot be accepted again, and neither can an older one that is
still inside the drift window. The last accepted step is recorded per client in
the SQLite `totp_accepted_steps` table, claimed by a single conditional upsert.
This is deliberately not in-process state: with more than one uvicorn worker, a
dictionary in memory would let the same code be spent once per worker.

## Client binding

A seed belongs to exactly one client certificate. `ACVP_TOTP_SEEDS` maps the
client's **SHA-256 certificate fingerprint** - the identity established by the
first factor - to its Base64 seed:

```bash
export ACVP_TOTP_SEEDS='{"5C2326D7...985CB6": "<base64 seed>"}'
```

Keys may be given lowercase or with colons; they are normalised. A key that is
not a 64-character hex fingerprint is refused at startup, which rules out the
shared `"default"` entry that a per-installation seed would otherwise invite.
The credentials specification binds the seed to the certificate used in the
handshake, so a seed several clients could present would erase the identity the
first factor just established.

Enabling TOTP without mTLS is refused outright rather than silently degrading:

> the successful first-factor authentication is a prerequisite for performing
> the second factor authentication with TOTP

A login that somehow arrives with no client identity is refused with 403 rather
than falling back to any seed.

An unenrolled certificate gets the same 401 `INVALID_CREDENTIALS` as a wrong
code. Whether a given certificate is enrolled is not something an
unauthenticated caller should be able to probe.

## Seed provisioning

The credentials specification issues seeds through accreditation:

> each participating partner to ACVTS that implements this architecture shall
> obtain a Base64-encoded client TOTP key upon completing a successful
> National Voluntary Laboratory Accreditation Program (NVLAP) accreditation

and points at RFC 4226 section 7.5 for generation and management. Seeds shorter
than 20 bytes are refused: RFC 4226 section 7.5 requires 128 bits and
recommends 160. NIST issues 24-byte seeds.

For development:

```bash
python3 -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(24)).decode())"
```

## Server time

The credentials specification requires the server clock to be synchronised:

> the server shall use the Network Time Protocol (NTP) to synchronize with the
> NIST time server at **time.nist.gov**. It is expected that clients use a
> corresponding methodology to prevent clock skew.

This is an operating-system concern and the application cannot enforce it. The
one-step window absorbs client skew and network delay, not server drift: a
server whose clock is more than 30 seconds out will reject every correct code.

On the deployment host:

```
# /etc/ntp.conf or the systemd-timesyncd equivalent
server time.nist.gov iburst
```

macOS: `sudo sntp -sS time.nist.gov`. Verify with `chronyc tracking` or
`timedatectl show-timesync`.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ACVP_TOTP_ENABLED` | `false` | Require a TOTP as the login password |
| `ACVP_TOTP_SEEDS` | unset | JSON object: certificate fingerprint to Base64 seed |

Enabling TOTP requires `ACVP_MTLS_ENABLED=true` and at least one seed, or the
server refuses to serve.

## Not in this phase

- Seed rotation, or any store other than the environment.
- Enforcing the issued JWT on any route.
- Recording the certificate identity in the JWT `sub`.
- NTP synchronisation itself, which is a host configuration task.
