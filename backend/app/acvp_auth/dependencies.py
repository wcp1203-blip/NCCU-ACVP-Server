"""Route dependencies that require a JWT access token.

Section 12.3.1: "In order to access any resource which requires authorization a
client must supply the JWT as an Authorization header value as a Bearer token."

Section 12.16.2.2: the accessToken issued when a test session is created "MUST
be supplied as described in Section 12.3 in order to access the Test Session".
A login-level token therefore does not reach a session's own resources, and one
session's token does not reach another's.

Enforcement is opt-in through ACVP_AUTH_ENABLED. With it off these dependencies
are inert, which keeps the existing frontend and IUT test scripts working while
they are updated; nothing else about the request changes.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from starlette.requests import Request

from ..acvp_protocol.errors import AcvpProtocolError
from .settings import AuthSettings, AuthSettingsError, get_auth_settings
from .tokens import AccessTokenError, decode_access_token, session_subject


BEARER_PREFIX = "bearer "


def require_access_token(request: Request) -> Optional[Dict[str, Any]]:
    """Require any valid access token. Returns its claims, or None when off."""
    settings = _settings(request)
    if settings is None:
        return None
    return _decode_bearer(request, settings)


def require_session_access(
    sessionId: str, request: Request  # noqa: N803 - matches the route path parameter
) -> Optional[Dict[str, Any]]:
    """Require the access token issued for this specific test session."""
    settings = _settings(request)
    if settings is None:
        return None
    claims = _decode_bearer(request, settings)
    _require_subject(claims, session_subject(sessionId), request)
    return claims


def require_vector_set_access(
    vectorSetId: str, request: Request  # noqa: N803 - matches the route path parameter
) -> Optional[Dict[str, Any]]:
    """Require the token of whichever test session owns this vector set.

    These flat `/acvp/v1/vectorSets/{vectorSetId}` routes are local
    compatibility aliases for the canonical nested ones, so they must not be a
    way around the section 12.16.2.2 scoping the nested routes enforce.
    """
    settings = _settings(request)
    if settings is None:
        return None
    claims = _decode_bearer(request, settings)

    # Imported here: the storage layer pulls in the protocol service, and this
    # module is imported from the route table it belongs to.
    from ..storage.sqlite_store import get_acvp_vector_set

    vector_set = get_acvp_vector_set(vectorSetId)
    if vector_set is None:
        # Unknown vector set: a valid token is still required, and the route
        # returns its own 404 so that authorization does not disclose which
        # identifiers exist.
        return claims
    _require_subject(claims, session_subject(str(vector_set["testSessionId"])), request)
    return claims


def _settings(request: Request) -> Optional[AuthSettings]:
    try:
        settings = get_auth_settings()
    except AuthSettingsError as exc:
        raise AcvpProtocolError(
            status_code=500,
            code="AUTH_CONFIGURATION_ERROR",
            message=str(exc),
            path=request.url.path,
        ) from exc
    return settings if settings.auth_enabled else None


def _decode_bearer(request: Request, settings: AuthSettings) -> Dict[str, Any]:
    header = request.headers.get("Authorization", "")
    if not header.lower().startswith(BEARER_PREFIX):
        raise AcvpProtocolError(
            status_code=401,
            code="MISSING_ACCESS_TOKEN",
            message=(
                "This resource requires an access token supplied as an "
                "Authorization header value as a Bearer token."
            ),
            path=request.url.path,
        )
    token = header[len(BEARER_PREFIX) :].strip()
    try:
        return decode_access_token(token, settings=settings)
    except AccessTokenError as exc:
        raise AcvpProtocolError(
            status_code=401,
            code="INVALID_ACCESS_TOKEN",
            message=exc.message,
            path=request.url.path,
            details={"reason": exc.reason},
        ) from exc


def _require_subject(claims: Dict[str, Any], expected: str, request: Request) -> None:
    if claims.get("sub") != expected:
        raise AcvpProtocolError(
            status_code=403,
            code="FORBIDDEN_ACCESS_TOKEN",
            message=(
                "This access token is not authorized for this test session. "
                "Supply the accessToken returned when the session was created."
            ),
            path=request.url.path,
        )
