"""Access token enforcement on /acvp/v1 resources.

Section 12.3.1: a client must supply the JWT as an Authorization header value
as a Bearer token. Section 12.16.2.2: the accessToken issued with a test
session MUST be supplied to access that Test Session.

Spec: https://pages.nist.gov/ACVP/draft-fussell-acvp-spec.html
"""
from __future__ import annotations

from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from app.acvp_auth.tokens import create_access_token, session_subject
from app.main import app


SEED_32_BYTES = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"


def _session_payload(vs_id: int = 3501) -> Dict[str, Any]:
    """A prompt-based session, so creation needs no native ML-DSA oracle."""
    return {
        "autoGenerateExpectedResults": False,
        "prompt": {
            "vsId": vs_id,
            "algorithm": "ML-DSA",
            "mode": "keyGen",
            "revision": "FIPS204",
            "testGroups": [
                {
                    "tgId": 1,
                    "testType": "AFT",
                    "parameterSet": "ML-DSA-44",
                    "tests": [{"tcId": 1, "seed": SEED_32_BYTES}],
                }
            ],
        },
    }


@pytest.fixture
def client() -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def auth_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACVP_AUTH_ENABLED", "true")
    monkeypatch.setenv("ACVP_LOGIN_PASSWORD", "acvp-demo")


def _body(response: Any) -> Dict[str, Any]:
    content = response.json()
    assert isinstance(content, list) and content[0] == {"acvVersion": "1.0"}
    return content[1]


def _login(client: TestClient) -> str:
    response = client.post(
        "/acvp/v1/login", json=[{"acvVersion": "1.0"}, {"password": "acvp-demo"}]
    )
    assert response.status_code == 200
    return _body(response)["accessToken"]


def _bearer(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_session(client: TestClient, token: str) -> Dict[str, Any]:
    response = client.post(
        "/acvp/v1/testSessions",
        json=_session_payload(),
        headers=_bearer(token),
    )
    assert response.status_code == 200, response.text
    return _body(response)


# --- section 12.16.2.2 response fields -----------------------------------------


def test_created_session_carries_its_own_access_token(client: TestClient) -> None:
    created = _body(
        client.post("/acvp/v1/testSessions", json=_session_payload())
    )

    assert isinstance(created["accessToken"], str) and created["accessToken"]
    # Section 12.16.2.1 defaults encryptAtRest to false; this server never
    # encrypts at rest, so it reports the default rather than omitting it.
    assert created["encryptAtRest"] is False


def test_session_token_is_scoped_to_that_session(client: TestClient) -> None:
    created = _body(
        client.post("/acvp/v1/testSessions", json=_session_payload())
    )
    from app.acvp_auth.tokens import decode_access_token

    claims = decode_access_token(created["accessToken"])
    assert claims["sub"] == session_subject(created["testSessionId"])


def test_encrypt_at_rest_is_refused_rather_than_ignored(client: TestClient) -> None:
    # Silently ignoring it would tell a client its data is encrypted when the
    # session is stored in plain SQLite.
    response = client.post(
        "/acvp/v1/testSessions",
        json={**_session_payload(), "encryptAtRest": True},
    )

    assert response.status_code == 400
    assert _body(response)["error"]["code"] == "UNSUPPORTED_ENCRYPT_AT_REST"


# --- enforcement off by default ------------------------------------------------


def test_resources_are_open_when_enforcement_is_off(client: TestClient) -> None:
    assert client.get("/acvp/v1/version").status_code == 200
    assert client.get("/acvp/v1/testSessions").status_code == 200


# --- enforcement on ------------------------------------------------------------


@pytest.mark.parametrize("path", ["/acvp/v1/version", "/acvp/v1/algorithms", "/acvp/v1/testSessions"])
def test_login_level_resources_require_a_token(
    client: TestClient, auth_on: None, path: str
) -> None:
    response = client.get(path)

    assert response.status_code == 401
    assert _body(response)["error"]["code"] == "MISSING_ACCESS_TOKEN"


def test_login_stays_reachable_without_a_token(client: TestClient, auth_on: None) -> None:
    # Section 10 is the way in; requiring a token here would be circular.
    assert _login(client)


def test_login_level_token_reaches_login_level_resources(
    client: TestClient, auth_on: None
) -> None:
    token = _login(client)

    assert client.get("/acvp/v1/version", headers=_bearer(token)).status_code == 200
    assert client.get("/acvp/v1/algorithms", headers=_bearer(token)).status_code == 200


@pytest.mark.parametrize(
    "header",
    [
        {"Authorization": "Bearer not.a.jwt"},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": "acvp-token"},
    ],
)
def test_unusable_authorization_headers_are_refused(
    client: TestClient, auth_on: None, header: Dict[str, str]
) -> None:
    response = client.get("/acvp/v1/version", headers=header)

    assert response.status_code == 401


def test_expired_token_is_refused(client: TestClient, auth_on: None) -> None:
    # Section 12.3.2: "Attempting to access a service with an expired JWT SHALL
    # result in a '401 Unauthorized' HTTP status code."
    import time

    expired = create_access_token(issued_at=int(time.time()) - 10_000)

    response = client.get("/acvp/v1/version", headers=_bearer(expired))

    assert response.status_code == 401
    assert _body(response)["error"]["code"] == "INVALID_ACCESS_TOKEN"


# --- section 12.16.2.2 scoping -------------------------------------------------


def test_session_resources_require_that_sessions_token(
    client: TestClient, auth_on: None
) -> None:
    login_token = _login(client)
    created = _create_session(client, login_token)
    session_id = created["testSessionId"]

    own = client.get(
        f"/acvp/v1/testSessions/{session_id}", headers=_bearer(created["accessToken"])
    )
    shared = client.get(
        f"/acvp/v1/testSessions/{session_id}", headers=_bearer(login_token)
    )

    assert own.status_code == 200
    # The login token is shared by every client, so it must not reach a session.
    assert shared.status_code == 403
    assert _body(shared)["error"]["code"] == "FORBIDDEN_ACCESS_TOKEN"


def test_one_sessions_token_does_not_reach_another(
    client: TestClient, auth_on: None
) -> None:
    login_token = _login(client)
    session_a = _create_session(client, login_token)
    session_b = _create_session(client, login_token)

    response = client.get(
        f"/acvp/v1/testSessions/{session_b['testSessionId']}",
        headers=_bearer(session_a["accessToken"]),
    )

    assert response.status_code == 403


def test_nested_vector_set_routes_are_scoped(client: TestClient, auth_on: None) -> None:
    login_token = _login(client)
    session_a = _create_session(client, login_token)
    session_b = _create_session(client, login_token)
    b_vector_set = session_b["vectorSetUrls"][0]

    own = client.get(b_vector_set, headers=_bearer(session_b["accessToken"]))
    other = client.get(b_vector_set, headers=_bearer(session_a["accessToken"]))

    # The owning token gets past authorization and reaches the state machine,
    # which refuses a vector set that has no expected results yet. The point
    # here is that it is not turned away as unauthorized.
    assert own.status_code != 403
    assert other.status_code == 403


def test_flat_vector_set_alias_is_not_a_way_around_scoping(
    client: TestClient, auth_on: None
) -> None:
    # These local compatibility aliases carry no session in the path, so they
    # are the obvious place for scoping to leak.
    login_token = _login(client)
    session_a = _create_session(client, login_token)
    session_b = _create_session(client, login_token)
    b_vector_set_id = session_b["vectorSetIds"][0]

    response = client.get(
        f"/acvp/v1/vectorSets/{b_vector_set_id}", headers=_bearer(session_a["accessToken"])
    )

    assert response.status_code == 403


def test_unknown_vector_set_does_not_disclose_existence(
    client: TestClient, auth_on: None
) -> None:
    login_token = _login(client)

    response = client.get(
        "/acvp/v1/vectorSets/00000000-0000-0000-0000-000000000000",
        headers=_bearer(login_token),
    )

    assert response.status_code == 404
