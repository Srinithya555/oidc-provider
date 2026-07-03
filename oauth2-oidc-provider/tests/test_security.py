"""
Security test suite. These tests are the actual interview-defensible proof
that the hardening claims in the README hold up — not just that the happy
path works, but that the specific attacks it's designed to stop are stopped.

Run:
    pytest tests/ -v
"""
import base64
import hashlib
import secrets
import time
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from app.app import create_app
from app.config import Config


class TestConfig(Config):
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


@pytest.fixture
def client():
    app = create_app(TestConfig)
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def do_full_login(client, code_challenge):
    resp = client.post("/login", data={
        "client_id": "demo-client",
        "redirect_uri": "http://localhost:8080/callback",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "scope": "openid profile",
        "state": "abc",
        "username": "alice",
        "password": "correct-horse-battery-staple",
    }, follow_redirects=False)
    location = resp.headers["Location"]
    return location.split("code=")[1].split("&")[0]


class TestPKCE:
    def test_authorize_requires_code_challenge(self, client):
        resp = client.get("/authorize", query_string={
            "client_id": "demo-client",
            "redirect_uri": "http://localhost:8080/callback",
        })
        assert resp.status_code == 400

    def test_token_exchange_fails_with_wrong_verifier(self, client):
        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        code = do_full_login(client, challenge)

        resp = client.post("/token", data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://localhost:8080/callback",
            "code_verifier": "wrong-verifier-entirely",
        })
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "invalid_grant"

    def test_token_exchange_succeeds_with_correct_verifier(self, client):
        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        code = do_full_login(client, challenge)

        resp = client.post("/token", data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://localhost:8080/callback",
            "code_verifier": verifier,
        })
        assert resp.status_code == 200
        body = resp.get_json()
        assert "access_token" in body and "refresh_token" in body


class TestAuthorizationCodeReplay:
    def test_code_cannot_be_used_twice(self, client):
        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        code = do_full_login(client, challenge)

        first = client.post("/token", data={
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "http://localhost:8080/callback", "code_verifier": verifier,
        })
        assert first.status_code == 200

        replay = client.post("/token", data={
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "http://localhost:8080/callback", "code_verifier": verifier,
        })
        assert replay.status_code == 400  # single-use enforced


class TestRedirectURIValidation:
    def test_unregistered_redirect_uri_rejected(self, client):
        resp = client.get("/authorize", query_string={
            "client_id": "demo-client",
            "redirect_uri": "http://evil.example.com/callback",
            "code_challenge": "somechallenge",
        })
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "invalid_request"


class TestRefreshTokenRotation:
    def test_rotated_token_reuse_revokes_family(self, client):
        verifier = b64url(secrets.token_bytes(32))
        challenge = b64url(hashlib.sha256(verifier.encode()).digest())
        code = do_full_login(client, challenge)
        tokens = client.post("/token", data={
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "http://localhost:8080/callback", "code_verifier": verifier,
        }).get_json()

        first_refresh = tokens["refresh_token"]

        # Rotate once — this is legitimate
        rotated = client.post("/token", data={
            "grant_type": "refresh_token", "refresh_token": first_refresh,
        })
        assert rotated.status_code == 200
        new_refresh = rotated.get_json()["refresh_token"]

        # Reuse of the OLD (already-rotated) token should trigger family revocation
        reuse = client.post("/token", data={
            "grant_type": "refresh_token", "refresh_token": first_refresh,
        })
        assert reuse.status_code == 400

        # Because the family was revoked, even the legitimately-rotated
        # new token should now be rejected too.
        blocked = client.post("/token", data={
            "grant_type": "refresh_token", "refresh_token": new_refresh,
        })
        assert blocked.status_code == 400


class TestJWTHardening:
    def test_userinfo_rejects_missing_token(self, client):
        resp = client.get("/userinfo")
        assert resp.status_code == 401

    def test_userinfo_rejects_garbage_token(self, client):
        resp = client.get("/userinfo", headers={"Authorization": "Bearer not-a-real-jwt"})
        assert resp.status_code == 401

    def test_userinfo_rejects_alg_none_token(self, client):
        """
        Classic alg=none attack: attacker crafts a JWT with header {"alg":"none"}
        and no signature, hoping a naive verifier skips signature checking.
        PyJWT with algorithms=["RS256"] pinned should reject this outright.
        """
        import json
        header = b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        payload = b64url(json.dumps({"sub": "alice", "iss": "http://localhost:5000"}).encode())
        forged_token = f"{header}.{payload}."
        resp = client.get("/userinfo", headers={"Authorization": f"Bearer {forged_token}"})
        assert resp.status_code == 401


class TestLoginHardening:
    def test_wrong_password_generic_error(self, client):
        resp = client.post("/login", data={
            "client_id": "demo-client",
            "redirect_uri": "http://localhost:8080/callback",
            "code_challenge": "x", "code_challenge_method": "S256",
            "username": "alice", "password": "wrong-password",
        })
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "access_denied"

    def test_nonexistent_user_same_generic_error(self, client):
        """Ensures no username-enumeration signal between 'wrong password' and 'no such user'."""
        resp = client.post("/login", data={
            "client_id": "demo-client",
            "redirect_uri": "http://localhost:8080/callback",
            "code_challenge": "x", "code_challenge_method": "S256",
            "username": "no-such-user", "password": "whatever",
        })
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "access_denied"
