from __future__ import annotations

import time
from typing import Any, Dict, Optional

import jwt

from .settings import AuthSettings, get_auth_settings


# Spec section 12.3: "The first four claims are required" - iss, nbf, exp, iat.
# "pkey" is an optional private claim tied to encryptAtRest (section 12.16.2)
# and is not issued by this skeleton.
REQUIRED_CLAIMS = ("iss", "nbf", "exp", "iat")

DEFAULT_SUBJECT = "acvp-client"

# Section 12.16.2.2 issues an accessToken per test session and requires it to
# access that session, but does not define how the binding is expressed. This
# subject convention is private to this server.
SESSION_SUBJECT_PREFIX = "session:"


def session_subject(test_session_id: str) -> str:
    return f"{SESSION_SUBJECT_PREFIX}{test_session_id}"


class AccessTokenError(Exception):
    """A presented JWT cannot be accepted."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.message = message
        self.reason = reason


def create_access_token(
    subject: str = DEFAULT_SUBJECT,
    *,
    settings: Optional[AuthSettings] = None,
    issued_at: Optional[int] = None,
) -> str:
    resolved = settings or get_auth_settings()
    now = int(time.time()) if issued_at is None else int(issued_at)
    claims: Dict[str, Any] = {
        "iss": resolved.jwt_issuer,
        "sub": subject or DEFAULT_SUBJECT,
        "iat": now,
        "nbf": now,
        "exp": now + resolved.jwt_expire_seconds,
    }
    return jwt.encode(claims, resolved.jwt_secret, algorithm=resolved.jwt_algorithm)


def decode_access_token(
    token: Any,
    *,
    verify_exp: bool = True,
    settings: Optional[AuthSettings] = None,
) -> Dict[str, Any]:
    """Decode and verify an access token.

    ``algorithms`` is an allow-list, so the unsecured ``{"alg": "none"}`` form
    shown in section 12.3 can never be accepted here. ``verify_exp`` is relaxed
    only for the section 10.1 renewal flow: the claim must still be present,
    it is simply not enforced as unexpired.
    """
    resolved = settings or get_auth_settings()
    if not isinstance(token, str) or not token:
        raise AccessTokenError(
            "accessToken must be a JWT string.", reason="MalformedToken"
        )
    try:
        return jwt.decode(
            token,
            resolved.jwt_secret,
            algorithms=[resolved.jwt_algorithm],
            issuer=resolved.jwt_issuer,
            options={"require": list(REQUIRED_CLAIMS), "verify_exp": verify_exp},
        )
    except jwt.PyJWTError as exc:
        raise AccessTokenError(
            "The supplied accessToken is not valid.",
            reason=type(exc).__name__,
        ) from exc
