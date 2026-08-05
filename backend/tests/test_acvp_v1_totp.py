"""TOTP second factor.

The protocol specification never mentions TOTP; every parameter here comes from
the NIST credentials specification:
https://github.com/usnistgov/ACVP/wiki/Credentials-Specification-for-Accessing-ACVP
"""
from __future__ import annotations

import base64
import json
import time
from typing import Any, Dict

import pytest

from app.acvp_auth import totp
from app.acvp_auth.settings import AuthSettingsError, get_auth_settings
from app.acvp_auth.totp import TotpSeedError
from app.storage.sqlite_store import get_totp_last_step

from test_acvp_v1_login import _body, _error, _login_payload, post_login


# RFC 6238 Appendix B uses "12345678901234567890123456789012" for the SHA-256
# rows; the credentials specification pins this implementation to SHA-256.
RFC_SEED = base64.b64encode(b"12345678901234567890123456789012").decode()

CLIENT_A = "5C2326D77CB33C74B220561083DD09E89B0181639E90BF89B9999AD6F4985CB6"
CLIENT_B = "D89672EA4431A4F371B5BB2FB7E133FCB91697635E48587BBF07C4C7A3FF69B1"

SEED_A = base64.b64encode(b"nccu-acvp-client-a-seed-32bytes!").decode()
SEED_B = base64.b64encode(b"nccu-acvp-client-b-seed-32bytes!").decode()


@pytest.fixture
def totp_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACVP_MTLS_ENABLED", "true")
    monkeypatch.setenv("ACVP_PROXY_SECRET", "a-long-enough-proxy-secret")
    monkeypatch.setenv("ACVP_TOTP_ENABLED", "true")
    monkeypatch.setenv(
        "ACVP_TOTP_SEEDS", json.dumps({CLIENT_A: SEED_A, CLIENT_B: SEED_B})
    )


# --- RFC 6238 Appendix B, SHA-256 column ---------------------------------------


@pytest.mark.parametrize(
    "unix_time,expected",
    [
        (59, "46119246"),
        (1111111109, "68084774"),
        (1111111111, "67062674"),
        (1234567890, "91819424"),
        (2000000000, "90698825"),
        (20000000000, "77737706"),
    ],
)
def test_rfc6238_sha256_vectors(unix_time: int, expected: str) -> None:
    assert totp.code_at(RFC_SEED, unix_time) == expected


def test_credentials_specification_parameters() -> None:
    assert totp.STEP_SECONDS == 30
    assert totp.DIGITS == 8
    assert totp.DRIFT_WINDOW == 1


def test_t0_offset_from_unix_time_is_zero() -> None:
    # "The T0 (time) offset from UNIX time shall be zero": the code for t=0 and
    # for t=29 are the same step, and t=30 begins the next one.
    assert totp.code_at(RFC_SEED, 0) == totp.code_at(RFC_SEED, 29)
    assert totp.code_at(RFC_SEED, 30) != totp.code_at(RFC_SEED, 29)


def test_leading_zeros_are_preserved_as_an_eight_character_string() -> None:
    for step in range(4000):
        code = totp.code_at(SEED_A, step * totp.STEP_SECONDS)
        assert isinstance(code, str)
        assert len(code) == 8 and code.isdigit()


def test_seed_must_be_base64() -> None:
    with pytest.raises(TotpSeedError):
        totp.code_at("not base64!!", 0)


# --- drift window and replay ---------------------------------------------------


def test_accepts_the_current_and_adjacent_steps() -> None:
    now = 1_700_000_000
    for offset in (-totp.STEP_SECONDS, 0, totp.STEP_SECONDS):
        assert totp.verify(
            f"{CLIENT_A}-{offset}", SEED_A, totp.code_at(SEED_A, now + offset), now=now
        )


def test_rejects_two_steps_away() -> None:
    now = 1_700_000_000
    for offset in (-2 * totp.STEP_SECONDS, 2 * totp.STEP_SECONDS):
        assert not totp.verify(
            CLIENT_A, SEED_A, totp.code_at(SEED_A, now + offset), now=now
        )


def test_a_code_cannot_be_used_twice() -> None:
    now = 1_700_000_000
    code = totp.code_at(SEED_A, now)

    assert totp.verify(CLIENT_A, SEED_A, code, now=now)
    assert not totp.verify(CLIENT_A, SEED_A, code, now=now)


def test_an_earlier_code_cannot_follow_a_later_one() -> None:
    now = 1_700_000_000
    assert totp.verify(CLIENT_A, SEED_A, totp.code_at(SEED_A, now), now=now)
    # The previous window is still inside the drift range, but it is older than
    # the step already accepted.
    older = totp.code_at(SEED_A, now - totp.STEP_SECONDS)
    assert not totp.verify(CLIENT_A, SEED_A, older, now=now)


def test_replay_state_is_per_client() -> None:
    now = 1_700_000_000

    assert totp.verify(CLIENT_A, SEED_A, totp.code_at(SEED_A, now), now=now)
    assert totp.verify(CLIENT_B, SEED_B, totp.code_at(SEED_B, now), now=now)


def test_replay_state_is_persistent_not_in_process() -> None:
    # The store is SQLite, so a second uvicorn worker sees the same state.
    now = 1_700_000_000
    totp.verify(CLIENT_A, SEED_A, totp.code_at(SEED_A, now), now=now)

    assert get_totp_last_step(CLIENT_A) == now // totp.STEP_SECONDS


@pytest.mark.parametrize("code", ["", "1234567", "abcdefgh", "４６１１９２４６", None])
def test_rejects_unusable_codes(code: Any) -> None:
    assert not totp.verify(CLIENT_A, SEED_A, code, now=1_700_000_000)


# --- configuration -------------------------------------------------------------


def test_totp_without_mtls_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    # "the successful first-factor authentication is a prerequisite for
    # performing the second factor authentication with TOTP"
    monkeypatch.setenv("ACVP_TOTP_ENABLED", "true")
    monkeypatch.setenv("ACVP_MTLS_ENABLED", "false")
    monkeypatch.setenv("ACVP_TOTP_SEEDS", json.dumps({CLIENT_A: SEED_A}))

    with pytest.raises(AuthSettingsError, match="ACVP_MTLS_ENABLED"):
        get_auth_settings()


def test_totp_without_seeds_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACVP_MTLS_ENABLED", "true")
    monkeypatch.setenv("ACVP_PROXY_SECRET", "a-long-enough-proxy-secret")
    monkeypatch.setenv("ACVP_TOTP_ENABLED", "true")
    monkeypatch.delenv("ACVP_TOTP_SEEDS", raising=False)

    with pytest.raises(AuthSettingsError):
        get_auth_settings()


@pytest.mark.parametrize(
    "key",
    ["default", "CN=acvp-client", "5C2326D7", CLIENT_A.lower() + "extra"],
)
def test_seed_keys_must_be_certificate_fingerprints(
    monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    # No shared "default" entry: a seed is bound to one client certificate.
    monkeypatch.setenv("ACVP_MTLS_ENABLED", "true")
    monkeypatch.setenv("ACVP_PROXY_SECRET", "a-long-enough-proxy-secret")
    monkeypatch.setenv("ACVP_TOTP_ENABLED", "true")
    monkeypatch.setenv("ACVP_TOTP_SEEDS", json.dumps({key: SEED_A}))

    with pytest.raises(AuthSettingsError, match="fingerprint"):
        get_auth_settings()


def test_short_seeds_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    # RFC 4226 section 7.5 recommends at least 160 bits.
    monkeypatch.setenv("ACVP_MTLS_ENABLED", "true")
    monkeypatch.setenv("ACVP_PROXY_SECRET", "a-long-enough-proxy-secret")
    monkeypatch.setenv("ACVP_TOTP_ENABLED", "true")
    monkeypatch.setenv(
        "ACVP_TOTP_SEEDS",
        json.dumps({CLIENT_A: base64.b64encode(b"too-short-seed").decode()}),
    )

    with pytest.raises(AuthSettingsError, match="RFC 4226"):
        get_auth_settings()


def test_fingerprint_keys_are_case_and_separator_insensitive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    colonized = ":".join(
        CLIENT_A[i : i + 2] for i in range(0, len(CLIENT_A), 2)
    ).lower()
    monkeypatch.setenv("ACVP_MTLS_ENABLED", "true")
    monkeypatch.setenv("ACVP_PROXY_SECRET", "a-long-enough-proxy-secret")
    monkeypatch.setenv("ACVP_TOTP_ENABLED", "true")
    monkeypatch.setenv("ACVP_TOTP_SEEDS", json.dumps({colonized: SEED_A}))

    assert get_auth_settings().totp_seeds[CLIENT_A] == SEED_A


def test_totp_disabled_by_default() -> None:
    assert get_auth_settings().totp_enabled is False


# --- login integration ---------------------------------------------------------


def test_login_accepts_a_fresh_totp(totp_env: None) -> None:
    code = totp.code_at(SEED_A, time.time())

    body = _body(post_login(_login_payload(password=code), client_fingerprint=CLIENT_A))

    assert body["accessToken"]


def test_login_rejects_the_static_password_once_totp_is_on(totp_env: None) -> None:
    response = post_login(
        _login_payload(password="acvp-demo"), client_fingerprint=CLIENT_A
    )

    assert response.status_code == 401
    assert _error(response)["code"] == "INVALID_CREDENTIALS"


def test_login_rejects_another_clients_code(totp_env: None) -> None:
    # A code minted from client B's seed must not authenticate client A.
    code = totp.code_at(SEED_B, time.time())

    response = post_login(_login_payload(password=code), client_fingerprint=CLIENT_A)

    assert response.status_code == 401


def test_login_rejects_a_replayed_code(totp_env: None) -> None:
    code = totp.code_at(SEED_A, time.time())

    assert _body(post_login(_login_payload(password=code), client_fingerprint=CLIENT_A))
    replayed = post_login(_login_payload(password=code), client_fingerprint=CLIENT_A)

    assert replayed.status_code == 401


def test_login_without_a_client_identity_is_refused(totp_env: None) -> None:
    # Fail closed rather than fall back to a shared seed.
    code = totp.code_at(SEED_A, time.time())

    response = post_login(_login_payload(password=code))

    assert response.status_code == 403
    assert _error(response)["code"] == "CLIENT_CERTIFICATE_REQUIRED"


def test_login_from_an_unenrolled_certificate_looks_like_a_bad_code(
    totp_env: None,
) -> None:
    unenrolled = "A" * 64
    code = totp.code_at(SEED_A, time.time())

    response = post_login(_login_payload(password=code), client_fingerprint=unenrolled)

    assert response.status_code == 401
    assert _error(response)["code"] == "INVALID_CREDENTIALS"
