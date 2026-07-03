"""
Core security primitives: PKCE verification and JWT (RS256) issuance/verification.

Why RS256 instead of HS256:
- HS256 uses one shared secret for signing AND verifying. Any service that
  verifies tokens must hold the same secret used to sign them — if that
  secret leaks anywhere, an attacker can forge tokens.
- RS256 signs with a PRIVATE key and verifies with the corresponding PUBLIC
  key. Resource servers only ever need the public key (published at
  /.well-known/jwks.json), so a compromised resource server can't forge
  new tokens. This is the standard pattern for any real OIDC provider.

Why we explicitly pin `algorithms=["RS256"]` on decode:
- The classic "alg=none" / algorithm-confusion attack works by getting a
  verifier to accept a token signed with an unexpected algorithm (e.g.
  tricking an RS256 verifier into treating the RSA public key as an HMAC
  secret, so anyone with the public key — which is, well, public — can
  forge tokens). Never trust the `alg` header in the token itself; always
  pin the expected algorithm on the verifying side.
"""
import base64
import hashlib
import time
import jwt
from cryptography.hazmat.primitives import serialization


def verify_pkce(code_verifier: str, code_challenge: str, method: str = "S256") -> bool:
    if method != "S256":
        # Plain method is a legacy fallback and is intentionally NOT supported —
        # it provides no protection against authorization code interception.
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return secrets_compare(computed_challenge, code_challenge)


def secrets_compare(a: str, b: str) -> bool:
    """Constant-time string comparison to avoid timing side-channels."""
    import hmac
    return hmac.compare_digest(a, b)


class TokenService:
    def __init__(self, private_key_path: str, public_key_path: str, key_id: str, issuer: str):
        with open(private_key_path, "rb") as f:
            self._private_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(public_key_path, "rb") as f:
            self._public_key = serialization.load_pem_public_key(f.read())
        self.key_id = key_id
        self.issuer = issuer

    def issue_access_token(self, subject: str, client_id: str, scope: str, ttl_seconds: int) -> str:
        now = int(time.time())
        payload = {
            "iss": self.issuer,
            "sub": subject,
            "aud": client_id,
            "scope": scope,
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": base64.urlsafe_b64encode(hashlib.sha256(f"{subject}{now}".encode()).digest()[:12]).decode(),
        }
        return jwt.encode(payload, self._private_key, algorithm="RS256", headers={"kid": self.key_id})

    def verify_access_token(self, token: str, expected_audience: str = None) -> dict:
        options = {"require": ["exp", "iat", "sub", "iss"]}
        if expected_audience is None:
            # /userinfo accepts tokens issued for ANY client of this IdP, so we
            # don't pin an audience here — but we still explicitly disable aud
            # verification (rather than relying on passing None as a side
            # effect) so the intent is visible in code review.
            options["verify_aud"] = False
            return jwt.decode(
                token,
                self._public_key,
                algorithms=["RS256"],  # pinned — never read alg from the token
                issuer=self.issuer,
                options=options,
            )
        return jwt.decode(
            token,
            self._public_key,
            algorithms=["RS256"],
            issuer=self.issuer,
            audience=expected_audience,
            options=options,
        )

    def jwks(self) -> dict:
        pub_numbers = self._public_key.public_numbers()
        def b64(n: int) -> str:
            byte_len = (n.bit_length() + 7) // 8
            return base64.urlsafe_b64encode(n.to_bytes(byte_len, "big")).rstrip(b"=").decode()
        return {
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": self.key_id,
                "n": b64(pub_numbers.n),
                "e": b64(pub_numbers.e),
            }]
        }
