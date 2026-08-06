from __future__ import annotations

import base64
import binascii
import json
import os
from dataclasses import dataclass
from typing import Dict, Mapping, Optional


DEFAULT_JWT_ALGORITHM = "HS256"
DEFAULT_JWT_ISSUER = "acvp-server"
DEFAULT_JWT_EXPIRE_SECONDS = 1800
DEFAULT_LOGIN_PASSWORD = "acvp-demo"
# At least 32 bytes so HS256 signing does not sit below the RFC 7518 section 3.2
# recommended key length even in local development.
DEFAULT_JWT_SECRET = "local-skeleton-dev-only-not-a-secret"

# Secrets that ship with the skeleton. They keep local development working but
# are never usable once ACVP_AUTH_ENV declares a production deployment.
PLACEHOLDER_SECRETS = frozenset({DEFAULT_JWT_SECRET, "change-me-dev-only"})

MINIMUM_PRODUCTION_SECRET_LENGTH = 32
MINIMUM_PROXY_SECRET_LENGTH = 16
# RFC 4226 section 7.5 requires at least 128 bits of shared secret and
# recommends 160. NIST issues 24-byte seeds for ACVTS.
MINIMUM_TOTP_SEED_BYTES = 20

DEFAULT_MTLS_EXEMPT_PATHS = ("/api/health",)


class AuthSettingsError(ValueError):
    """The auth configuration is unusable; the server must fail closed."""


@dataclass(frozen=True)
class AuthSettings:
    jwt_secret: str
    jwt_algorithm: str
    jwt_issuer: str
    jwt_expire_seconds: int
    login_password: str
    large_endpoint_required: bool
    size_constraint: int
    mtls_enabled: bool
    proxy_secret: Optional[str]
    mtls_exempt_paths: tuple[str, ...]
    totp_enabled: bool
    totp_seeds: Mapping[str, str]
    auth_enabled: bool


def get_auth_settings() -> AuthSettings:
    """Read auth configuration from the environment.

    Deliberately uncached so tests can monkeypatch the environment, matching
    ``app.genval.settings``.
    """
    jwt_secret = os.environ.get("ACVP_JWT_SECRET", DEFAULT_JWT_SECRET)
    jwt_algorithm = os.environ.get("ACVP_JWT_ALGORITHM", DEFAULT_JWT_ALGORITHM)
    jwt_issuer = os.environ.get("ACVP_JWT_ISSUER", DEFAULT_JWT_ISSUER)
    jwt_expire_seconds = _positive_int_env(
        "ACVP_JWT_EXPIRE_SECONDS", DEFAULT_JWT_EXPIRE_SECONDS
    )
    login_password = os.environ.get("ACVP_LOGIN_PASSWORD", DEFAULT_LOGIN_PASSWORD)

    if _is_production():
        if jwt_secret in PLACEHOLDER_SECRETS:
            raise AuthSettingsError(
                "ACVP_AUTH_ENV=production requires ACVP_JWT_SECRET to be set to a "
                "real secret; the shipped placeholder is refused."
            )
        if len(jwt_secret) < MINIMUM_PRODUCTION_SECRET_LENGTH:
            raise AuthSettingsError(
                "ACVP_AUTH_ENV=production requires ACVP_JWT_SECRET to be at least "
                f"{MINIMUM_PRODUCTION_SECRET_LENGTH} characters."
            )

    large_endpoint_required, size_constraint = _resolve_submission_size()
    mtls_enabled, proxy_secret = _resolve_mtls()
    totp_enabled, totp_seeds = _resolve_totp(mtls_enabled=mtls_enabled)
    return AuthSettings(
        jwt_secret=jwt_secret,
        jwt_algorithm=jwt_algorithm,
        jwt_issuer=jwt_issuer,
        jwt_expire_seconds=jwt_expire_seconds,
        login_password=login_password,
        large_endpoint_required=large_endpoint_required,
        size_constraint=size_constraint,
        mtls_enabled=mtls_enabled,
        proxy_secret=proxy_secret,
        mtls_exempt_paths=_resolve_mtls_exempt_paths(),
        totp_enabled=totp_enabled,
        totp_seeds=totp_seeds,
        # Off by default: turning it on makes every /acvp/v1 resource require a
        # Bearer token, which the frontend and IUT test scripts do not yet send.
        auth_enabled=_bool_env("ACVP_AUTH_ENABLED", False),
    )


def _resolve_totp(*, mtls_enabled: bool) -> tuple[bool, Mapping[str, str]]:
    """Resolve the TOTP second factor.

    The credentials specification states that "the successful first-factor
    authentication is a prerequisite for performing the second factor
    authentication with TOTP", and derives the client identity from the
    certificate used in the handshake. A TOTP seed therefore has nothing to
    key on unless mTLS is enforcing, so enabling one without the other is a
    configuration error rather than a weaker-but-working mode.
    """
    totp_enabled = _bool_env("ACVP_TOTP_ENABLED", False)
    if not totp_enabled:
        return False, {}

    if not mtls_enabled:
        raise AuthSettingsError(
            "ACVP_TOTP_ENABLED=true requires ACVP_MTLS_ENABLED=true. TOTP is the "
            "second factor; the credentials specification makes successful "
            "first-factor mutual TLS authentication a prerequisite for it, and "
            "the seed is keyed by the client certificate."
        )

    seeds = _parse_totp_seeds(os.environ.get("ACVP_TOTP_SEEDS"))
    if not seeds:
        raise AuthSettingsError(
            "ACVP_TOTP_ENABLED=true requires ACVP_TOTP_SEEDS, a JSON object "
            "mapping each client certificate SHA-256 fingerprint to its "
            "Base64 seed."
        )
    return True, seeds


def _parse_totp_seeds(raw: Optional[str]) -> Mapping[str, str]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AuthSettingsError(f"ACVP_TOTP_SEEDS must be a JSON object: {exc}") from None
    if not isinstance(parsed, dict):
        raise AuthSettingsError("ACVP_TOTP_SEEDS must be a JSON object.")

    seeds: Dict[str, str] = {}
    for client_key, seed in parsed.items():
        if not isinstance(seed, str):
            raise AuthSettingsError(
                f"ACVP_TOTP_SEEDS[{client_key!r}] must be a Base64 string."
            )
        # No shared fallback entry: the credentials specification binds a seed
        # to one client certificate, so a seed every client could use would
        # defeat the identity the first factor establishes.
        normalized = client_key.strip().upper().replace(":", "")
        if not _is_fingerprint(normalized):
            raise AuthSettingsError(
                f"ACVP_TOTP_SEEDS keys must be client certificate SHA-256 "
                f"fingerprints (64 hex characters); got {client_key!r}."
            )
        try:
            decoded = base64.b64decode(seed, validate=True)
        except (binascii.Error, ValueError):
            raise AuthSettingsError(
                f"ACVP_TOTP_SEEDS[{client_key!r}] is not valid Base64."
            ) from None
        if len(decoded) < MINIMUM_TOTP_SEED_BYTES:
            raise AuthSettingsError(
                f"ACVP_TOTP_SEEDS[{client_key!r}] decodes to {len(decoded)} bytes; "
                f"RFC 4226 section 7.5 recommends at least "
                f"{MINIMUM_TOTP_SEED_BYTES}."
            )
        seeds[normalized] = seed
    return seeds


def _is_fingerprint(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789ABCDEF" for char in value)


def _resolve_mtls() -> tuple[bool, Optional[str]]:
    """Resolve mTLS enforcement, refusing to enable it without a proxy secret.

    Fail closed: with no real shared secret anything able to reach uvicorn
    could forge the proxy's client-certificate verdict, which would make the
    section 4.2 mutual authentication requirement decorative.
    """
    mtls_enabled = _bool_env("ACVP_MTLS_ENABLED", False)
    proxy_secret = os.environ.get("ACVP_PROXY_SECRET")
    if not mtls_enabled:
        return False, proxy_secret

    if (
        not proxy_secret
        or proxy_secret in PLACEHOLDER_SECRETS
        or len(proxy_secret) < MINIMUM_PROXY_SECRET_LENGTH
    ):
        raise AuthSettingsError(
            "ACVP_MTLS_ENABLED=true requires ACVP_PROXY_SECRET to be a real "
            f"secret of at least {MINIMUM_PROXY_SECRET_LENGTH} characters. "
            'Generate one with: python3 -c "import secrets; '
            'print(secrets.token_urlsafe(32))"'
        )
    return True, proxy_secret


def _resolve_mtls_exempt_paths() -> tuple[str, ...]:
    raw = os.environ.get("ACVP_MTLS_EXEMPT_PATHS")
    if raw is None:
        return DEFAULT_MTLS_EXEMPT_PATHS
    paths = tuple(part.strip() for part in raw.split(",") if part.strip())
    for path in paths:
        if path.startswith("/acvp/"):
            raise AuthSettingsError(
                f"ACVP_MTLS_EXEMPT_PATHS may not exempt the protocol namespace: {path}"
            )
    return paths


def _resolve_submission_size() -> tuple[bool, int]:
    """Resolve the section 9 / section 10 submission-size advertisement.

    Section 10 defines sizeConstraint as "the maximum value, in bytes, of a
    submission not required to use the [large endpoint] or -1 if
    largeEndpointRequired is false", so the two values cannot be configured
    independently.
    """
    large_endpoint_required = _bool_env("ACVP_LARGE_ENDPOINT_REQUIRED", False)
    if not large_endpoint_required:
        return False, -1

    size_constraint = _positive_int_env("ACVP_SIZE_CONSTRAINT", 0)
    if size_constraint <= 0:
        raise AuthSettingsError(
            "ACVP_LARGE_ENDPOINT_REQUIRED=true requires ACVP_SIZE_CONSTRAINT to be "
            "a positive byte count."
        )
    return True, size_constraint


def _is_production() -> bool:
    return os.environ.get("ACVP_AUTH_ENV", "dev").strip().lower() in {
        "production",
        "prod",
    }


def _bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise AuthSettingsError(f"{name} must be a boolean value, got {raw!r}.")


def _positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise AuthSettingsError(f"{name} must be an integer, got {raw!r}.") from None
    if value <= 0:
        raise AuthSettingsError(f"{name} must be positive, got {value}.")
    return value
