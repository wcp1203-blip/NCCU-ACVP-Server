"""RFC 6238 TOTP second factor.

The protocol specification does not mention TOTP at all. The parameters below
come from the NIST credentials specification, which pins every one of them:
https://github.com/usnistgov/ACVP/wiki/Credentials-Specification-for-Accessing-ACVP

    "HMAC-SHA-256 based on SHA-256 shall be used in this implementation"
    "the number of digits produced based on RFC 4226 shall be 8 digits. Note
     that any leading zeros in the TOTP value shall be preserved up to the
     8-digit length"
    "The time step (or X as specified in RFC 6238) shall be 30 seconds"
    "The T0 (time) offset from UNIX time shall be zero"

and the acceptance window:

    "there is the option on the part of the server to allow a 'window,'
     checking OTP values a specified number of steps either forward or backward
     from the current step ... likely one step backward and forward"

Correctness is pinned to the RFC 6238 Appendix B SHA-256 vectors in
backend/tests/test_acvp_v1_totp.py.

The seed is bound to a client identity - the credentials specification derives
that identity from the certificate used in the mTLS handshake, so a seed is
never shared between clients and TOTP cannot be used without the first factor.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import struct
import time
from hashlib import sha256
from typing import Optional

from ..storage.sqlite_store import claim_totp_step


STEP_SECONDS = 30
DIGITS = 8
# One step either side, per the credentials specification. The server is
# expected to be NTP-synchronised with time.nist.gov, so this covers client
# clock skew and network delay, not server drift.
DRIFT_WINDOW = 1


class TotpSeedError(ValueError):
    """A configured TOTP seed is unusable."""


def decode_seed(seed_b64: str) -> bytes:
    try:
        return base64.b64decode(seed_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise TotpSeedError("TOTP seed is not valid Base64") from exc


def code_at(seed_b64: str, unix_time: float) -> str:
    """The 8-digit code for this seed at this instant.

    Returned as a string so that leading zeros survive, as the credentials
    specification requires. Codes are compared as strings and never as ints.
    """
    key = decode_seed(seed_b64)
    step = int(unix_time) // STEP_SECONDS
    digest = hmac.new(key, struct.pack(">Q", step), sha256).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 10 ** DIGITS:0{DIGITS}d}"


def verify(
    client_key: str,
    seed_b64: str,
    code: str,
    *,
    now: Optional[float] = None,
) -> bool:
    """Check a submitted code for one client, tolerating drift and rejecting replays.

    Every window in range is always evaluated and compared in constant time, so
    the duration of a failed check does not reveal which window, if any,
    matched. A matching step is then claimed in persistent storage; the claim
    fails if that step or a later one was already used by this client.
    """
    if not isinstance(code, str) or not code:
        return False
    try:
        code_bytes = code.encode("ascii")
    except UnicodeEncodeError:
        return False

    current = int(time.time() if now is None else now) // STEP_SECONDS
    matched: Optional[int] = None
    for step in range(current - DRIFT_WINDOW, current + DRIFT_WINDOW + 1):
        expected = code_at(seed_b64, step * STEP_SECONDS).encode("ascii")
        if hmac.compare_digest(expected, code_bytes) and matched is None:
            matched = step

    if matched is None:
        return False
    return claim_totp_step(client_key, matched)
