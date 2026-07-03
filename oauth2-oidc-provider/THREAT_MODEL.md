# Threat Model

Scope: the authorization server implemented in this repo (`app/`). Out of
scope: the demo client itself (`scripts/demo_client.py` is a test harness,
not a hardened client implementation), and infrastructure-level concerns
(TLS termination, host hardening, DDoS protection) which are assumed to sit
in front of this in a real deployment.

## 1. Assets

- User credentials (passwords)
- Authorization codes
- Access tokens (JWTs)
- Refresh tokens
- The RSA private signing key

## 2. Threats and mitigations

### T1: Authorization code interception
**Scenario:** On mobile/native apps, the redirect back to the client can be
intercepted by another app registered for the same custom URI scheme. On
web, a code could leak via browser history, referrer headers, or a
malicious proxy.

**Mitigation:** PKCE (RFC 7636) with S256 challenge method, **required for
all clients**, not just "public" ones as the spec technically requires.
Even if a code is intercepted, it's useless without the `code_verifier`
that only the legitimate client generated and held in memory.

**Residual risk:** If the *entire* client (including the verifier in
memory) is compromised, PKCE doesn't help — that's a different threat
(client compromise, out of scope for a server-side control).

### T2: Authorization code replay
**Scenario:** An attacker captures a valid authorization code and races the
legitimate client to redeem it first, or redeems it a second time after the
legitimate exchange.

**Mitigation:** Codes are single-use (`used` flag set atomically at
redemption, checked before any token issuance) and expire after 60 seconds.

### T3: JWT algorithm confusion / `alg=none`
**Scenario:** Classic attack against poorly-configured JWT verifiers:
either present a token with `alg: none` and no signature, hoping the
verifier skips signature checking, or (with RS256/HS256 confusion) get a
verifier that expects HS256 to accept a token signed with the *public* RS256
key as if it were an HMAC secret — which is public, so anyone can forge it.

**Mitigation:** `jwt.decode(..., algorithms=["RS256"])` — the verifying
algorithm is pinned explicitly by the server, never read from the
attacker-controlled token header. Tested in
`tests/test_security.py::TestJWTHardening::test_userinfo_rejects_alg_none_token`.

### T4: Refresh token theft and replay
**Scenario:** A refresh token is exfiltrated (XSS, log leakage, insecure
storage on the client) and an attacker uses it to mint new access tokens
long after the legitimate session should have ended.

**Mitigation:** Refresh token rotation — every use issues a new refresh
token and immediately revokes the old one. Critically, if the *old*
(already-rotated) token is ever presented again, that's a strong signal of
theft (a legitimate client would never do this, since it only holds the
newest token), so the **entire token family** is revoked, forcing
re-authentication. This limits an attacker's window even after successful
theft, and gives the legitimate user's next refresh attempt a chance to
detect the compromise (their token was already used/rotated by the
attacker) rather than silently continuing.

**Residual risk:** If both the legitimate user and attacker have valid
tokens from before either one rotates, whoever rotates first "wins" and the
other is locked out — this is the expected/documented tradeoff of rotation
schemes, not a bug.

### T5: Refresh token database leak
**Scenario:** The database is compromised (SQL injection elsewhere, backup
leak, insider access).

**Mitigation:** Refresh tokens are stored as `sha256(token)`, never
plaintext. A DB leak alone doesn't give an attacker usable tokens — same
principle as password hashing.

**Residual risk:** SHA-256 is fast, unlike bcrypt/argon2 used for
passwords. This is an intentional tradeoff: refresh tokens are already
high-entropy random values (`secrets.token_urlsafe(48)`), not
low-entropy user-chosen secrets, so a fast hash is appropriate here — brute
forcing a 48-byte random token from its hash is infeasible regardless of
hash speed. Using a slow password-hash algorithm here would just add
unnecessary CPU load with no real security benefit.

### T6: Open redirect / redirect_uri tampering
**Scenario:** An attacker registers a client, then submits an
`/authorize` request with a `redirect_uri` pointing to an attacker-controlled
domain, hoping the code (or worse, an implicit-flow token) gets sent there.

**Mitigation:** `redirect_uri` is checked against an **exact-match
allow-list** stored per client, not a prefix or pattern match (which are
frequently bypassable). Tested in
`tests/test_security.py::TestRedirectURIValidation`.

### T7: Username enumeration
**Scenario:** Different error messages/response codes for "wrong password"
vs. "no such user" let an attacker build a list of valid usernames to
target with credential stuffing.

**Mitigation:** `/login` returns the same generic `access_denied` error
regardless of which check failed. Tested in
`tests/test_security.py::TestLoginHardening`.

### T8: Credential stuffing / brute force
**Scenario:** Automated attempts against `/login` or code-guessing against
`/token`.

**Mitigation:** Rate limiting (20/minute) on both endpoints via
Flask-Limiter.

**Residual risk (documented, not solved here):** IP-based rate limiting is
bypassable with botnets/proxy rotation. A production system needs
additional controls: CAPTCHA after N failures, anomaly detection, and
ideally a WAF layer. This is called out explicitly rather than glossed
over — claiming rate limiting alone "solves" brute forcing would be
inaccurate.

### T9: Private signing key compromise
**Scenario:** The RSA private key used to sign tokens leaks.

**Mitigation:** Key file permissions restricted to `0600` on generation.
Private key never transmitted anywhere — only the public key is exposed
(via JWKS).

**Residual risk:** This demo uses a single static key with no rotation
mechanism. A production IdP would rotate keys periodically, publish
multiple `kid`-tagged keys in JWKS during the overlap window, and pull keys
from a proper KMS/HSM rather than a file on disk — noted as a known
limitation in the README rather than implemented here, since key rotation
infrastructure is a separate, substantial project in its own right.

## 3. Explicitly out of scope for this project

- Transport security (TLS) — assumed handled by a reverse proxy in front of
  this app; running Flask's dev server directly in production is itself an
  anti-pattern independent of anything in this code.
- Multi-factor authentication.
- Consent screens / scope-based user consent UI.
- Distributed deployment concerns (this uses in-process rate limiting state
  and a single SQLite file — fine for demonstrating the auth logic, not for
  horizontal scaling).
