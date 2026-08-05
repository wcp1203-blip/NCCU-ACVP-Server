"""POST /acvp/v1/login - spec sections 9, 10.1, 10.2 and 12.3.

Spec: https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict

import jwt
import pytest
from fastapi.responses import JSONResponse

from app.acvp_auth.settings import AuthSettingsError, get_auth_settings
from app.acvp_auth.tokens import REQUIRED_CLAIMS, create_access_token
from app.acvp_protocol.routes import post_acvp_v1_login
from starlette.requests import Request


def post_login(payload: Any, *, client_fingerprint: Any = None, **query: Any) -> Any:
    """Call the route the way FastAPI would, with an optional mTLS identity."""
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/acvp/v1/login",
            "headers": [],
            "query_string": b"",
        }
    )
    if client_fingerprint is not None:
        request.state.client_fingerprint = client_fingerprint
    return post_acvp_v1_login(request, payload, **query)


def _login_payload(**body: Any) -> Any:
    return [{"acvVersion": "1.0"}, body]


def _body(response: Any) -> Dict[str, Any]:
    """Unwrap the ACVP envelope returned by the route."""
    if isinstance(response, JSONResponse):
        content = json.loads(response.body.decode("utf-8"))
    else:
        content = response
    assert isinstance(content, list) and len(content) == 2
    assert content[0] == {"acvVersion": "1.0"}
    return content[1]


def _error(response: Any) -> Dict[str, Any]:
    assert isinstance(response, JSONResponse)
    return _body(response)["error"]


@pytest.fixture(autouse=True)
def _default_auth_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ACVP_AUTH_ENV", raising=False)
    monkeypatch.delenv("ACVP_JWT_SECRET", raising=False)
    monkeypatch.delenv("ACVP_LARGE_ENDPOINT_REQUIRED", raising=False)
    monkeypatch.delenv("ACVP_SIZE_CONSTRAINT", raising=False)
    monkeypatch.setenv("ACVP_LOGIN_PASSWORD", "acvp-demo")


# --- section 10.2 response shape / section 9 size advertisement ----------------


def test_login_returns_access_token_with_submission_size_fields() -> None:
    body = _body(post_login(_login_payload(password="acvp-demo")))

    assert isinstance(body["accessToken"], str) and body["accessToken"]
    # Section 9: the server MUST state both of these in the section 10 response.
    assert body["largeEndpointRequired"] is False
    assert body["sizeConstraint"] == -1


def test_size_constraint_is_minus_one_while_large_endpoint_not_required() -> None:
    # Section 10: sizeConstraint is "-1 if largeEndpointRequired is false".
    settings = get_auth_settings()
    assert settings.large_endpoint_required is False
    assert settings.size_constraint == -1


def test_large_endpoint_without_size_constraint_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ACVP_LARGE_ENDPOINT_REQUIRED", "true")

    with pytest.raises(AuthSettingsError):
        get_auth_settings()

    error = _error(post_login(_login_payload(password="acvp-demo")))
    assert error["code"] == "AUTH_CONFIGURATION_ERROR"


def test_large_endpoint_advertises_configured_size_constraint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ACVP_LARGE_ENDPOINT_REQUIRED", "true")
    monkeypatch.setenv("ACVP_SIZE_CONSTRAINT", "1048576")

    body = _body(post_login(_login_payload(password="acvp-demo")))

    assert body["largeEndpointRequired"] is True
    assert body["sizeConstraint"] == 1048576


# --- section 12.3 claims -------------------------------------------------------


def test_access_token_carries_the_four_required_claims() -> None:
    body = _body(post_login(_login_payload(password="acvp-demo")))
    claims = jwt.decode(
        body["accessToken"],
        get_auth_settings().jwt_secret,
        algorithms=["HS256"],
        issuer="acvp-server",
    )

    for claim in REQUIRED_CLAIMS:
        assert claim in claims, f"section 12.3 requires the {claim} claim"
    assert claims["iss"] == "acvp-server"
    assert claims["exp"] > claims["iat"]


def test_token_signed_with_another_secret_is_not_accepted() -> None:
    now = int(time.time())
    forged = jwt.encode(
        {"iss": "acvp-server", "sub": "acvp-client", "iat": now, "nbf": now, "exp": now + 60},
        "attacker-secret",
        algorithm="HS256",
    )

    response = post_login(
        _login_payload(password="acvp-demo", accessToken=forged)
    )

    assert response.status_code == 401
    assert _error(response)["code"] == "INVALID_ACCESS_TOKEN"


def test_unsecured_alg_none_token_is_not_accepted() -> None:
    # Section 12.3 shows an unsecured {"alg": "none"} JWT as a permitted form;
    # this server deliberately refuses it.
    now = int(time.time())
    unsecured = jwt.encode(
        {"iss": "acvp-server", "sub": "acvp-client", "iat": now, "nbf": now, "exp": now + 60},
        key="",
        algorithm="none",
    )

    response = post_login(
        _login_payload(password="acvp-demo", accessToken=unsecured)
    )

    assert response.status_code == 401


# --- section 10.1 renewal ------------------------------------------------------


def test_renewal_with_expired_token_succeeds_and_keeps_subject() -> None:
    settings = get_auth_settings()
    expired = create_access_token(
        "session:5", settings=settings, issued_at=int(time.time()) - 10_000
    )

    body = _body(
        post_login(_login_payload(password="acvp-demo", accessToken=expired))
    )
    renewed = jwt.decode(
        body["accessToken"],
        settings.jwt_secret,
        algorithms=["HS256"],
        issuer=settings.jwt_issuer,
    )

    assert renewed["sub"] == "session:5"
    assert renewed["exp"] > int(time.time())


def test_renewal_with_malformed_token_returns_401() -> None:
    response = post_login(
        _login_payload(password="acvp-demo", accessToken="not.a.jwt")
    )

    assert response.status_code == 401
    assert _error(response)["code"] == "INVALID_ACCESS_TOKEN"


def test_renewal_with_token_array_is_rejected() -> None:
    # Section 10.3 multi-refresh lives at /login/refresh and is not implemented.
    response = post_login(
        _login_payload(password="acvp-demo", accessToken=["a", "b"])
    )

    assert response.status_code == 400
    assert _error(response)["code"] == "INVALID_REQUEST"


# --- credential and envelope errors -------------------------------------------


def test_wrong_password_returns_401() -> None:
    response = post_login(_login_payload(password="nope"))

    assert response.status_code == 401
    assert _error(response)["code"] == "INVALID_CREDENTIALS"


def test_missing_password_returns_400() -> None:
    response = post_login(_login_payload())

    assert response.status_code == 400
    assert _error(response)["code"] == "INVALID_REQUEST"


@pytest.mark.parametrize(
    "payload,expected_code",
    [
        ({"password": "acvp-demo"}, "INVALID_ACVP_ENVELOPE"),
        ([{"acvVersion": "1.0"}], "INVALID_ACVP_ENVELOPE"),
        ([{"version": "1.0"}, {"password": "acvp-demo"}], "INVALID_ACVP_ENVELOPE"),
        ([{"acvVersion": "1.0"}, "nope"], "INVALID_ACVP_ENVELOPE"),
        ([{"acvVersion": "2.0"}, {"password": "acvp-demo"}], "UNSUPPORTED_ACVP_VERSION"),
    ],
)
def test_envelope_errors(payload: Any, expected_code: str) -> None:
    response = post_login(payload)

    assert response.status_code == 400
    assert _error(response)["code"] == expected_code


def test_errors_use_the_acvp_error_object_not_fastapi_detail() -> None:
    # Regression guard: the reference implementation raised HTTPException, which
    # renders as {"detail": ...} and does not match the repository error shape.
    response = post_login(_login_payload(password="nope"))
    body = _body(response)

    assert "detail" not in body
    assert set(body["error"]) >= {"code", "message", "path", "requestId"}
    assert response.headers["X-Request-ID"] == body["error"]["requestId"]


# --- workflow profile ----------------------------------------------------------


def test_strict_workflow_profile_returns_the_bare_spec_body() -> None:
    body = _body(
        post_login(_login_payload(password="acvp-demo"), workflowProfile="strict")
    )

    assert set(body) == {"accessToken", "largeEndpointRequired", "sizeConstraint"}


def test_local_workflow_profile_keeps_skeleton_metadata() -> None:
    body = _body(post_login(_login_payload(password="acvp-demo")))

    assert body["extensions"]["localFips204Skeleton"]["productionReady"] is False


# --- production fail-closed ----------------------------------------------------


def test_production_env_refuses_the_placeholder_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ACVP_AUTH_ENV", "production")

    with pytest.raises(AuthSettingsError):
        get_auth_settings()


def test_production_env_accepts_a_real_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ACVP_AUTH_ENV", "production")
    monkeypatch.setenv("ACVP_JWT_SECRET", "x" * 32)

    assert get_auth_settings().jwt_secret == "x" * 32
