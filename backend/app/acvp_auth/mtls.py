"""mTLS first-factor enforcement.

Spec section 4.2 states that "A validation authority SHALL use a combination of
HTTPS, TLS 1.2 or greater and mutual authentication", with a carve-out only for
servers built "for the purposes of internal organizational testing only". The
NIST credentials specification adds that the server "links a client ID to a
successful first-factor authentication upon completing the two-way TLS
handshake with the client ID corresponding to the client certificate used in
the handshake".

TLS itself is terminated by a reverse proxy (see deploy/nginx.conf), which
verifies the client certificate and forwards the outcome:

    X-Proxy-Secret  shared secret proving the request came through the proxy
    X-Client-Verify "SUCCESS" | "FAILED" | "NONE" (nginx $ssl_client_verify)
    X-Client-Cert   the client certificate, URL-encoded PEM
    X-Client-DN     the certificate subject DN, for audit records only

Without the shared secret an attacker could reach uvicorn directly and forge
X-Client-Verify, so a request missing or mismatching it is refused before the
certificate headers are read at all.

The client identity is the SHA-256 fingerprint of the DER certificate - the
same value as `openssl x509 -fingerprint -sha256`. A DN string is not used as
the identity: DNs need RFC 4514 normalisation to compare safely, and truncating
one to bound its length can make two distinct certificates collide.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import urllib.parse
from typing import Any, Awaitable, Callable, Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from ..acvp_protocol.errors import acvp_error_response
from .settings import AuthSettings, AuthSettingsError, get_auth_settings


PROXY_SECRET_HEADER = "X-Proxy-Secret"
CLIENT_VERIFY_HEADER = "X-Client-Verify"
CLIENT_CERT_HEADER = "X-Client-Cert"
CLIENT_DN_HEADER = "X-Client-DN"

VERIFY_SUCCESS = "SUCCESS"

# Audit field only. Bounded so a hostile DN cannot bloat a log line; the value
# is never used to decide identity, so truncation here cannot merge two clients.
MAX_AUDIT_DN_LENGTH = 256


class ClientCertificateError(ValueError):
    """The forwarded client certificate cannot be turned into an identity."""


def client_fingerprint(escaped_cert: str) -> str:
    """SHA-256 fingerprint of a URL-encoded PEM certificate, uppercase hex.

    Matches `openssl x509 -fingerprint -sha256` with the separators removed.
    """
    pem = urllib.parse.unquote(escaped_cert)
    body = "".join(
        line.strip() for line in pem.splitlines() if "-----" not in line
    )
    if not body:
        raise ClientCertificateError("client certificate is empty")
    try:
        der = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ClientCertificateError("client certificate is not valid PEM") from exc
    if not der:
        raise ClientCertificateError("client certificate is empty")
    return hashlib.sha256(der).hexdigest().upper()


def audit_dn(raw_dn: str) -> str:
    return "".join(char for char in raw_dn if char.isprintable())[:MAX_AUDIT_DN_LENGTH]


class MTLSMiddleware(BaseHTTPMiddleware):
    """Require a proxy-verified client certificate when mTLS is enabled.

    Runs before routing, so it also covers POST /acvp/v1/login: the NIST
    credentials specification makes first-factor success "a prerequisite for
    performing the second factor authentication with TOTP", and the login
    endpoint is where that second factor is presented.
    """

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        try:
            settings = get_auth_settings()
        except AuthSettingsError as exc:
            return acvp_error_response(
                status_code=500,
                code="AUTH_CONFIGURATION_ERROR",
                message=str(exc),
                path=request.url.path,
                request=request,
                enveloped=True,
            )

        if not settings.mtls_enabled:
            return await call_next(request)
        if request.url.path in settings.mtls_exempt_paths:
            return await call_next(request)

        refusal = _verify_proxy(request, settings)
        if refusal is not None:
            return refusal

        identity = _resolve_identity(request)
        if isinstance(identity, Response):
            return identity

        request.state.client_fingerprint = identity
        request.state.client_dn = audit_dn(request.headers.get(CLIENT_DN_HEADER, ""))
        return await call_next(request)


def _verify_proxy(request: Request, settings: AuthSettings) -> Optional[Response]:
    """Refuse anything that did not arrive through the trusted TLS proxy.

    Settings validation guarantees a real proxy secret whenever mTLS is on, so
    this check can never be configured away.
    """
    supplied = request.headers.get(PROXY_SECRET_HEADER, "")
    expected = settings.proxy_secret or ""
    if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
        return acvp_error_response(
            status_code=403,
            code="DIRECT_ACCESS_DENIED",
            message="Requests must be routed through the TLS terminating proxy.",
            path=request.url.path,
            request=request,
            enveloped=True,
        )
    return None


def _resolve_identity(request: Request) -> Any:  # noqa: ANN401 - str or Response
    if request.headers.get(CLIENT_VERIFY_HEADER) != VERIFY_SUCCESS:
        return acvp_error_response(
            status_code=403,
            code="CLIENT_CERTIFICATE_REQUIRED",
            message=(
                "Mutual TLS authentication is required; the client certificate "
                "is missing or was not verified."
            ),
            path=request.url.path,
            request=request,
            enveloped=True,
        )

    escaped_cert = request.headers.get(CLIENT_CERT_HEADER, "")
    if not escaped_cert:
        return acvp_error_response(
            status_code=403,
            code="CLIENT_CERTIFICATE_REQUIRED",
            message=(
                "The TLS proxy reported a verified client certificate but did "
                "not forward it."
            ),
            path=request.url.path,
            request=request,
            enveloped=True,
        )
    try:
        return client_fingerprint(escaped_cert)
    except ClientCertificateError as exc:
        return acvp_error_response(
            status_code=403,
            code="CLIENT_CERTIFICATE_INVALID",
            message=f"The forwarded client certificate is unusable: {exc}.",
            path=request.url.path,
            request=request,
            enveloped=True,
        )
