"""
Configuration for the OAuth2/OIDC provider.

Nothing here should be treated as production-ready secrets management —
in a real deployment these values come from a secrets manager (AWS Secrets
Manager, Vault, etc.), never from a checked-in .env file. This project
documents that limitation explicitly in THREAT_MODEL.md.
"""
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class Config:
    ISSUER = os.environ.get("OIDC_ISSUER", "http://localhost:5000")
    PRIVATE_KEY_PATH = os.path.join(BASE_DIR, "keys", "private_key.pem")
    PUBLIC_KEY_PATH = os.path.join(BASE_DIR, "keys", "public_key.pem")
    KEY_ID = os.environ.get("OIDC_KID", "key-1")

    # Token lifetimes — deliberately short-lived access tokens is a core
    # hardening decision (limits blast radius of a leaked token).
    ACCESS_TOKEN_TTL_SECONDS = int(os.environ.get("ACCESS_TOKEN_TTL", "300"))       # 5 min
    REFRESH_TOKEN_TTL_SECONDS = int(os.environ.get("REFRESH_TOKEN_TTL", "1209600")) # 14 days
    AUTH_CODE_TTL_SECONDS = int(os.environ.get("AUTH_CODE_TTL", "60"))              # 1 min

    # Rate limiting (mitigates token endpoint brute forcing / credential stuffing)
    RATELIMIT_DEFAULT = "100 per hour"
    RATELIMIT_TOKEN_ENDPOINT = "20 per minute"

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'oidc.db')}"
    )
