"""Session tokens: only a token we signed, with the configured algorithm,
before its expiry, is accepted. Everything else must decode to None, never
raise, so a bad cookie or header is just "not logged in"."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app.auth.security import create_access_token, decode_access_token, set_session_cookie
from app.config import get_settings


@pytest.fixture()
def secret(app_env):
    return get_settings().jwt_secret_key


def test_round_trip_keeps_subject_and_claims(secret):
    claims = decode_access_token(create_access_token("user-1", {"role": "analyst"}))
    assert claims["sub"] == "user-1" and claims["role"] == "analyst"


def test_expired_token_is_rejected(secret):
    token = jwt.encode({"sub": "u", "exp": datetime.now(UTC) - timedelta(seconds=5)}, secret)
    assert decode_access_token(token) is None


def test_token_signed_with_another_key_is_rejected(secret):
    token = jwt.encode({"sub": "u"}, "some-other-key-that-is-also-32-bytes!!", algorithm="HS256")
    assert decode_access_token(token) is None


def test_other_algorithms_and_unsigned_tokens_are_rejected(secret):
    # Same secret, different algorithm: accepted only if `algorithms` were left open.
    assert decode_access_token(jwt.encode({"sub": "u"}, secret, algorithm="HS512")) is None
    assert decode_access_token(jwt.encode({"sub": "u"}, None, algorithm="none")) is None


def test_tampered_payload_is_rejected(secret):
    header, _, signature = create_access_token("user-1", {"role": "analyst"}).split(".")
    forged_body = jwt.utils.base64url_encode(b'{"sub":"user-1","role":"admin"}').decode()
    assert decode_access_token(f"{header}.{forged_body}.{signature}") is None


@pytest.mark.parametrize("garbage", ["", "not-a-jwt", "a.b.c", "Bearer x"])
def test_malformed_input_is_none_not_an_exception(secret, garbage):
    assert decode_access_token(garbage) is None


@pytest.mark.parametrize(("app_env_value", "secure"), [("development", False), ("Production", True)])
def test_session_cookie_is_secure_in_production_whatever_the_case(monkeypatch, app_env_value, secure):
    from conftest import reset_runtime_caches
    from fastapi import Response

    monkeypatch.setenv("APP_ENV", app_env_value)
    reset_runtime_caches()
    response = Response()
    set_session_cookie(response, "token")
    cookie = response.headers["set-cookie"]
    assert ("Secure" in cookie) is secure
    assert "HttpOnly" in cookie and "SameSite=lax" in cookie
    reset_runtime_caches()
