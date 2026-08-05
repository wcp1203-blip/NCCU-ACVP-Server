from __future__ import annotations

import hmac
from typing import Any, Dict, Optional

from fastapi.responses import JSONResponse

from ..acvp_protocol.errors import acvp_error_response
from . import totp
from .settings import AuthSettings, AuthSettingsError, get_auth_settings
from .tokens import (
    DEFAULT_SUBJECT,
    AccessTokenError,
    create_access_token,
    decode_access_token,
)


LOGIN_PATH = "/acvp/v1/login"


def acvp_v1_login(payload: Any, *, client_key: Optional[str] = None) -> Any:
    """Handle POST /acvp/v1/login (spec section 10.1).

    ``client_key`` is the mTLS client identity established by the first factor
    (see ``acvp_auth.mtls``). It selects the TOTP seed when the second factor is
    enabled, and is what makes a code single-use per client.

    Returns the section 10.2 response body, or a JSONResponse error in the
    repository's ACVP error shape.
    """
    try:
        settings = get_auth_settings()
    except AuthSettingsError as exc:
        return acvp_error_response(
            status_code=500,
            code="AUTH_CONFIGURATION_ERROR",
            message=str(exc),
            path=LOGIN_PATH,
        )

    body = _parse_login_envelope(payload)
    if isinstance(body, JSONResponse):
        return body

    password = body.get("password")
    if not isinstance(password, str) or not password:
        return acvp_error_response(
            status_code=400,
            code="INVALID_REQUEST",
            message="Login request must include a password string.",
            path="$[1].password",
        )

    refusal = _check_credential(password, settings, client_key)
    if refusal is not None:
        return refusal

    subject = _renewal_subject(body, settings)
    if isinstance(subject, JSONResponse):
        return subject

    return login_response_body(
        create_access_token(subject, settings=settings), settings
    )


def _check_credential(
    password: str, settings: AuthSettings, client_key: Optional[str]
) -> Optional[JSONResponse]:
    """Validate the section 10.1 password field.

    With the second factor enabled that field carries a freshly generated TOTP
    rather than a static secret, which is how the credentials specification
    describes the exchange: "POST to /acvp/v1/login with the expired
    accessToken and a freshly generated TOTP".
    """
    if not settings.totp_enabled:
        if not _passwords_match(password, settings.login_password):
            return _invalid_credentials()
        return None

    if not client_key:
        # Unreachable in a correct deployment: settings refuse TOTP without
        # mTLS, and the middleware sets an identity before routing. Fail closed
        # rather than fall back to a shared seed.
        return acvp_error_response(
            status_code=403,
            code="CLIENT_CERTIFICATE_REQUIRED",
            message=(
                "TOTP authentication requires a verified client certificate; "
                "no client identity was established for this request."
            ),
            path=LOGIN_PATH,
        )

    seed = settings.totp_seeds.get(client_key)
    if seed is None:
        # Same shape as a bad code: whether a certificate is enrolled is not
        # something an unauthenticated caller should be able to probe.
        return _invalid_credentials()
    if not totp.verify(client_key, seed, password):
        return _invalid_credentials()
    return None


def _invalid_credentials() -> JSONResponse:
    return acvp_error_response(
        status_code=401,
        code="INVALID_CREDENTIALS",
        message="Invalid login credentials.",
        path="$[1].password",
    )


def login_response_body(access_token: str, settings: AuthSettings) -> Dict[str, Any]:
    """Build the section 10.2 response body.

    Section 9 requires the server to state whether large submission handling is
    needed, and the non-large maximum, within this response - so
    largeEndpointRequired and sizeConstraint are always present.
    """
    return {
        "accessToken": access_token,
        "largeEndpointRequired": settings.large_endpoint_required,
        "sizeConstraint": settings.size_constraint,
    }


def _renewal_subject(body: Dict[str, Any], settings: AuthSettings) -> Any:
    """Resolve the subject for the new token, honouring section 10.1 renewal.

    An expired-but-otherwise-valid token renews and keeps its subject; that is
    the entire point of the renewal form. Anything else is rejected rather than
    silently downgraded to a fresh login token.
    """
    raw_token = body.get("accessToken")
    if raw_token is None:
        return DEFAULT_SUBJECT
    if isinstance(raw_token, list):
        return acvp_error_response(
            status_code=400,
            code="INVALID_REQUEST",
            message=(
                "POST /acvp/v1/login renews a single accessToken string; the "
                "multi-token refresh of spec section 10.3 is not implemented."
            ),
            path="$[1].accessToken",
        )
    try:
        claims = decode_access_token(raw_token, verify_exp=False, settings=settings)
    except AccessTokenError as exc:
        return acvp_error_response(
            status_code=401,
            code="INVALID_ACCESS_TOKEN",
            message=exc.message,
            path="$[1].accessToken",
            details={"reason": exc.reason},
        )
    subject = claims.get("sub")
    return subject if isinstance(subject, str) and subject else DEFAULT_SUBJECT


def _parse_login_envelope(payload: Any) -> Any:
    if not isinstance(payload, list):
        return acvp_error_response(
            status_code=400,
            code="INVALID_ACVP_ENVELOPE",
            message="ACVP login request must be a JSON array.",
            path="$",
        )
    if len(payload) < 2:
        return acvp_error_response(
            status_code=400,
            code="INVALID_ACVP_ENVELOPE",
            message="ACVP envelope must contain version and body objects.",
            path="$",
        )
    version = payload[0]
    if not isinstance(version, dict) or "acvVersion" not in version:
        return acvp_error_response(
            status_code=400,
            code="INVALID_ACVP_ENVELOPE",
            message="ACVP envelope must start with an acvVersion object.",
            path="$[0].acvVersion",
        )
    if version.get("acvVersion") != "1.0":
        return acvp_error_response(
            status_code=400,
            code="UNSUPPORTED_ACVP_VERSION",
            message="Only acvVersion 1.0 is supported by this local skeleton.",
            path="$[0].acvVersion",
        )
    body = payload[1]
    if not isinstance(body, dict):
        return acvp_error_response(
            status_code=400,
            code="INVALID_ACVP_ENVELOPE",
            message="ACVP login envelope body must be a JSON object.",
            path="$[1]",
        )
    return body


def _passwords_match(supplied: str, expected: str) -> bool:
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))
