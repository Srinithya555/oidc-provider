# Hardened OAuth2 / OIDC Authorization Server

A from-scratch OAuth2 Authorization Code + PKCE provider with OpenID Connect
discovery, built to demonstrate identity/auth security engineering — not just
"use `flask-oauthlib` and call it a day."

This is a learning/demo implementation of OAuth2/OIDC concepts, not a
drop-in replacement for Auth0/Okta/Keycloak in production. It's missing
things production IdPs have: HA key rotation, distributed session storage,
consent screens, MFA, admin UI. The point is depth on the security
primitives, not feature completeness.

## Architecture

```
┌─────────┐  1. GET /authorize?code_challenge=...    ┌──────────────────┐
│ Client  │ ─────────────────────────────────────────▶│  /authorize      │
│ (SPA)   │                                            │  validates       │
│         │◀──────────── login form ───────────────────│  redirect_uri    │
│         │                                            └──────────────────┘
│         │  2. POST /login (credentials)                       │
│         │ ─────────────────────────────────────────▶ issues single-use
│         │◀──── 302 redirect w/ ?code= ───────────────  authorization code
│         │
│         │  3. POST /token (code + code_verifier)     ┌──────────────────┐
│         │ ─────────────────────────────────────────▶│  /token          │
│         │◀──── access_token (RS256 JWT) + refresh ────│  verifies PKCE   │
│         │                                            └──────────────────┘
│         │  4. GET /userinfo (Bearer access_token)    ┌──────────────────┐
│         │ ─────────────────────────────────────────▶│  /userinfo       │
│         │◀──── claims ────────────────────────────────│  verifies JWT    │
└─────────┘                                            └──────────────────┘
```

Tokens are signed with RS256 (private key never leaves the server); any
resource server can verify tokens using only the public JWKS at
`/.well-known/jwks.json` — it never needs a shared secret.

## Tech stack

- **Flask** — HTTP layer
- **PyJWT + cryptography** — RS256 JWT signing/verification
- **SQLAlchemy + SQLite** — persistence (swap the URI for Postgres in prod)
- **Flask-Limiter** — rate limiting on auth-sensitive endpoints
- **pytest** — security-focused test suite

## Setup

```bash
git clone <your-fork-url>
cd oauth2-oidc-provider
python3 -m venv venv
source venv/bin/activate            # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Generate the RSA signing keypair (creates keys/private_key.pem, public_key.pem)
python scripts/generate_keys.py

# Run the server
python -m app.app
# Server starts on http://localhost:5000
```

A demo client (`demo-client`) and demo user (`alice` / `correct-horse-battery-staple`)
are seeded automatically on first run.

## Running the demo flow end-to-end

In a second terminal, with the server running:

```bash
python scripts/demo_client.py
```

Expected output walks through: PKCE challenge generation → login →
authorization code issuance → token exchange → calling `/userinfo` →
refresh token rotation → **demonstrating that reusing an already-rotated
refresh token gets rejected and revokes the whole token family**.

## Running the security test suite

```bash
pytest tests/ -v
```

Tests cover (not just happy-path — see file for full list):
- PKCE required and correctly verified/rejected
- Authorization code single-use enforcement (replay attempt fails)
- Redirect URI allow-list enforcement (rejects unregistered URIs)
- Refresh token rotation + reuse-detection family revocation
- `alg=none` JWT forgery rejected
- Generic auth error responses (no username enumeration)

## Manual testing with curl

```bash
# 1. Discovery document
curl http://localhost:5000/.well-known/openid-configuration | python3 -m json.tool

# 2. Public keys (JWKS)
curl http://localhost:5000/.well-known/jwks.json | python3 -m json.tool

# 3. Full flow is easier via scripts/demo_client.py (curl can't easily do
#    PKCE + cookie-based sessions + redirects in one line), but you can
#    inspect a token you already have:
curl -H "Authorization: Bearer <access_token>" http://localhost:5000/userinfo
```

## Key security decisions (see THREAT_MODEL.md for full detail)

| Decision | Attack it mitigates |
|---|---|
| PKCE required for ALL clients (not just public) | Authorization code interception |
| RS256 instead of HS256 | Key confusion / shared-secret compromise |
| `algorithms=["RS256"]` pinned on decode | `alg=none` / algorithm confusion attacks |
| Authorization codes single-use, 60s TTL | Code replay |
| Refresh token rotation + family revocation | Stolen refresh token reuse |
| Refresh tokens stored as SHA-256 hash | Token value exposure on DB breach |
| Exact-match redirect_uri allow-list | Open-redirect token theft |
| Generic auth error messages | Username enumeration |
| Rate limiting on `/login`, `/token` | Credential stuffing / code brute-forcing |

## Known limitations

- SQLite is fine for a demo; a real deployment needs Postgres with proper
  connection pooling.
- Single signing key — production IdPs rotate keys and publish multiple
  JWKS entries during rotation windows.
- No MFA, no consent screen, no account lockout after N failed attempts
  (rate limiting alone isn't sufficient defense against slow-and-low
  credential stuffing across many IPs).
- The login form embeds hidden fields directly for demo simplicity; a real
  IdP would use signed/encrypted request objects (JAR) or server-side
  session state instead of round-tripping PKCE params through the browser.

  ## Screenshots

### Full authorization flow, end to end
![Demo client flow](screenshots/client.png)
Output of `python scripts/demo_client.py` — PKCE challenge generation,
login, authorization code issuance, token exchange, a call to
`/userinfo`, refresh token rotation, and the security check that matters
most: reusing an already-rotated refresh token is correctly rejected
with `invalid_grant` / `token family revoked`.

### Security test suite
![pytest passing](screenshots/test.png)
`pytest tests/ -v` — all 11 tests passing, including PKCE enforcement,
authorization code replay prevention, and `alg=none` JWT forgery rejection.

### Server running with audit logging
![Server logs](screenshots/server.png)
The server's audit log output during the flow above — every token
issuance and grant type is logged with a timestamp and client ID.

### OIDC discovery endpoint
![Discovery endpoint](screenshots/oidc-compliant-server.png)
`http://localhost:5000/.well-known/openid-configuration` — confirms the
server exposes a spec-compliant OIDC discovery document.

## License

MIT — see [LICENSE](./LICENSE).
