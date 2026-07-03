"""
SQLAlchemy models for clients, users, authorization codes, and refresh tokens.

Design decisions worth calling out (interview-relevant):
- Authorization codes are single-use: `used` flag is set atomically on
  redemption to prevent authorization code replay.
- Refresh tokens are stored as a SHA-256 hash, not plaintext — if the DB
  leaks, tokens can't be reused directly (same principle as password hashing).
- Refresh token rotation: every refresh issues a NEW refresh token and
  revokes the old one. If an old (already-rotated) refresh token is ever
  presented again, that's a signal of token theft, so we revoke the ENTIRE
  token family, not just the one token.
"""
import hashlib
import secrets
import time
from sqlalchemy import create_engine, Column, String, Integer, Boolean, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, relationship

Base = declarative_base()


class Client(Base):
    __tablename__ = "clients"
    client_id = Column(String, primary_key=True)
    client_secret_hash = Column(String, nullable=True)  # null => public client (PKCE required)
    redirect_uris = Column(String, nullable=False)  # comma-separated allow-list
    name = Column(String, nullable=False)


class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=lambda: secrets.token_hex(8))
    username = Column(String, unique=True, nullable=False)
    password_hash = Column(String, nullable=False)


class AuthorizationCode(Base):
    __tablename__ = "auth_codes"
    code = Column(String, primary_key=True)
    client_id = Column(String, ForeignKey("clients.client_id"), nullable=False)
    user_id = Column(String, ForeignKey("users.id"), nullable=False)
    redirect_uri = Column(String, nullable=False)
    code_challenge = Column(String, nullable=False)
    code_challenge_method = Column(String, nullable=False, default="S256")
    scope = Column(String, default="openid profile")
    expires_at = Column(Integer, nullable=False)
    used = Column(Boolean, default=False)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    token_hash = Column(String, primary_key=True)
    family_id = Column(String, nullable=False)  # groups rotated tokens together
    client_id = Column(String, ForeignKey("clients.client_id"), nullable=False)
    user_id = Column(String, ForeignKey("users.id"), nullable=False)
    scope = Column(String, default="openid profile")
    expires_at = Column(Integer, nullable=False)
    revoked = Column(Boolean, default=False)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode()).hexdigest()


def make_engine(db_uri: str):
    engine = create_engine(db_uri, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return engine


def make_session_factory(engine):
    return sessionmaker(bind=engine)
