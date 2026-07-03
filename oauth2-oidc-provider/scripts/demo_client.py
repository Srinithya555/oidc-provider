"""
Simulates a public client (e.g. a SPA) performing the full Authorization
Code + PKCE flow against the running provider.

Usage (with the server running on :5000):
    python scripts/demo_client.py
"""
import base64
import hashlib
import secrets
import re
import requests

BASE_URL = "http://localhost:5000"
CLIENT_ID = "demo-client"
REDIRECT_URI = "http://localhost:8080/callback"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def main():
    # 1. Client generates PKCE verifier/challenge
    code_verifier = b64url(secrets.token_bytes(32))
    code_challenge = b64url(hashlib.sha256(code_verifier.encode()).digest())
    print(f"[client] code_verifier={code_verifier[:16]}... code_challenge={code_challenge[:16]}...")

    # 2. Client sends user to /authorize (simulated with requests + form autofill)
    session = requests.Session()
    resp = session.get(f"{BASE_URL}/authorize", params={
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "scope": "openid profile",
        "state": "xyz123",
    })
    resp.raise_for_status()
    print("[client] received login page from /authorize")

    # 3. Simulate the user submitting credentials
    login_resp = session.post(f"{BASE_URL}/login", data={
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "scope": "openid profile",
        "state": "xyz123",
        "username": "alice",
        "password": "correct-horse-battery-staple",
    }, allow_redirects=False)

    location = login_resp.headers.get("Location", "")
    match = re.search(r"code=([^&]+)", location)
    if not match:
        print(f"[client] login failed: {login_resp.status_code} {login_resp.text}")
        return
    auth_code = match.group(1)
    print(f"[client] received authorization code: {auth_code[:16]}...")

    # 4. Exchange code (+ verifier) for tokens
    token_resp = session.post(f"{BASE_URL}/token", data={
        "grant_type": "authorization_code",
        "code": auth_code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": code_verifier,
    })
    tokens = token_resp.json()
    print(f"[client] tokens received: {list(tokens.keys())}")
    print(f"[client] access_token (truncated): {tokens['access_token'][:40]}...")

    # 5. Call a protected resource
    userinfo_resp = session.get(f"{BASE_URL}/userinfo", headers={
        "Authorization": f"Bearer {tokens['access_token']}"
    })
    print(f"[client] /userinfo -> {userinfo_resp.status_code} {userinfo_resp.json()}")

    # 6. Rotate the refresh token
    refresh_resp = session.post(f"{BASE_URL}/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
    })
    print(f"[client] refresh rotation -> {refresh_resp.status_code} {list(refresh_resp.json().keys())}")

    # 7. Demonstrate reuse detection: presenting the OLD refresh token again
    reuse_resp = session.post(f"{BASE_URL}/token", data={
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],  # already rotated away
    })
    print(f"[client] reuse of rotated token -> {reuse_resp.status_code} {reuse_resp.json()} (expected: 400, family revoked)")


if __name__ == "__main__":
    main()
