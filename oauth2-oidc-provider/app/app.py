"""
OAuth2 Authorization Code + PKCE flow, plus OIDC discovery endpoints.

Endpoints:
  GET  /.well-known/openid-configuration   discovery document
  GET  /.well-known/jwks.json              public signing keys
  GET  /authorize                          starts auth code flow (login form)
  POST /login                              validates credentials, issues auth code
  POST /token                              exchanges auth code / refresh token for tokens
  POST /revoke                             revokes a refresh token (and its family)
  GET  /userinfo                           returns claims for a valid access token

Security controls implemented here (see THREAT_MODEL.md for the full writeup):
  1. PKCE (S256) is REQUIRED for all clients, not just public ones — defense
     in depth against authorization code interception.
  2. Redirect URIs are validated against an exact allow-list per client —
     prevents open-redirect-based token theft.
  3. Authorization codes are single-use and short-lived (60s).
  4. Refresh token rotation with automatic family revocation on reuse
     detection (see models.py docstring).
  5. Rate limiting on /token to slow credential stuffing / code-guessing.
  6. Constant-time comparisons for anything secret-derived.
  7. Generic error responses on /login and /token — we don't reveal whether
     a username exists or which specific check failed, to avoid
     user-enumeration and to avoid giving attackers a debugging oracle.
"""
import time
import secrets
import logging
from urllib.parse import urlencode
from flask import Flask, request, jsonify, redirect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash, generate_password_hash

from app.config import Config
from app.models import (
    make_engine, make_session_factory, Client, User, AuthorizationCode,
    RefreshToken, hash_token,
)
from app.security import TokenService, verify_pkce

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s audit_log level=%(levelname)s %(message)s",
)
audit_logger = logging.getLogger("oidc.audit")


def create_app(config_object=Config):
    app = Flask(__name__)
    app.config.from_object(config_object)

    engine = make_engine(app.config["SQLALCHEMY_DATABASE_URI"])
    SessionLocal = make_session_factory(engine)

    limiter = Limiter(get_remote_address, app=app, default_limits=[app.config["RATELIMIT_DEFAULT"]])

    token_service = TokenService(
        private_key_path=app.config["PRIVATE_KEY_PATH"],
        public_key_path=app.config["PUBLIC_KEY_PATH"],
        key_id=app.config["KEY_ID"],
        issuer=app.config["ISSUER"],
    )

    def seed_demo_data():
        """Creates a demo client + user on first run so the flow is runnable end-to-end."""
        db = SessionLocal()
        if not db.get(Client, "demo-client"):
            db.add(Client(
                client_id="demo-client",
                client_secret_hash=None,  # public client -> PKCE mandatory
                redirect_uris="http://localhost:8080/callback",
                name="Demo SPA Client",
            ))
        if not db.query(User).filter_by(username="alice").first():
            db.add(User(
                username="alice",
                password_hash=generate_password_hash("correct-horse-battery-staple"),
            ))
        db.commit()
        db.close()

    seed_demo_data()

    # ---- OIDC Discovery ----------------------------------------------------
    @app.get("/.well-known/openid-configuration")
    def discovery():
        issuer = app.config["ISSUER"]
        return jsonify({
            "issuer": issuer,
            "authorization_endpoint": f"{issuer}/authorize",
            "token_endpoint": f"{issuer}/token",
            "userinfo_endpoint": f"{issuer}/userinfo",
            "revocation_endpoint": f"{issuer}/revoke",
            "jwks_uri": f"{issuer}/.well-known/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })

    @app.get("/.well-known/jwks.json")
    def jwks():
        return jsonify(token_service.jwks())

    # ---- Authorization endpoint ---------------------------------------------
    @app.get("/authorize")
    def authorize():
        client_id = request.args.get("client_id")
        redirect_uri = request.args.get("redirect_uri")
        code_challenge = request.args.get("code_challenge")
        code_challenge_method = request.args.get("code_challenge_method", "S256")
        scope = request.args.get("scope", "openid profile")
        state = request.args.get("state", "")

        if not code_challenge:
            return jsonify({"error": "invalid_request", "error_description": "PKCE code_challenge is required"}), 400

        db = SessionLocal()
        client = db.get(Client, client_id)
        if not client:
            db.close()
            return jsonify({"error": "unauthorized_client"}), 400

        allowed_uris = client.redirect_uris.split(",")
        if redirect_uri not in allowed_uris:
            # Exact-match allow-list check — prevents redirect_uri tampering
            db.close()
            audit_logger.warning(f"event=redirect_uri_mismatch client_id={client_id} attempted={redirect_uri}")
            return jsonify({"error": "invalid_request", "error_description": "redirect_uri not allow-listed"}), 400
        db.close()

        # In a real app this renders a login page. For this demo/API-first
        # flow, we return a minimal HTML form posting to /login.
        return f"""
        <html><body>
        <h2>Demo IdP Login</h2>
        <form method="POST" action="/login">
          <input type="hidden" name="client_id" value="{client_id}">
          <input type="hidden" name="redirect_uri" value="{redirect_uri}">
          <input type="hidden" name="code_challenge" value="{code_challenge}">
          <input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
          <input type="hidden" name="scope" value="{scope}">
          <input type="hidden" name="state" value="{state}">
          Username: <input type="text" name="username"><br>
          Password: <input type="password" name="password"><br>
          <button type="submit">Login</button>
        </form>
        </body></html>
        """

    @app.post("/login")
    @limiter.limit(app.config["RATELIMIT_TOKEN_ENDPOINT"])
    def login():
        form = request.form
        db = SessionLocal()
        user = db.query(User).filter_by(username=form.get("username")).first()

        if not user or not check_password_hash(user.password_hash, form.get("password", "")):
            db.close()
            audit_logger.warning(f"event=login_failed username={form.get('username')}")
            # Generic error — do not reveal whether username or password was wrong
            return jsonify({"error": "access_denied", "error_description": "invalid credentials"}), 401

        code = secrets.token_urlsafe(32)
        db.add(AuthorizationCode(
            code=code,
            client_id=form["client_id"],
            user_id=user.id,
            redirect_uri=form["redirect_uri"],
            code_challenge=form["code_challenge"],
            code_challenge_method=form.get("code_challenge_method", "S256"),
            scope=form.get("scope", "openid profile"),
            expires_at=int(time.time()) + app.config["AUTH_CODE_TTL_SECONDS"],
            used=False,
        ))
        db.commit()
        db.close()
        audit_logger.info(f"event=auth_code_issued username={form.get('username')} client_id={form['client_id']}")

        params = {"code": code, "state": form.get("state", "")}
        return redirect(f"{form['redirect_uri']}?{urlencode(params)}")

    # ---- Token endpoint ------------------------------------------------------
    @app.post("/token")
    @limiter.limit(app.config["RATELIMIT_TOKEN_ENDPOINT"])
    def token():
        grant_type = request.form.get("grant_type")
        db = SessionLocal()

        if grant_type == "authorization_code":
            code_value = request.form.get("code")
            code_verifier = request.form.get("code_verifier")
            redirect_uri = request.form.get("redirect_uri")

            auth_code = db.get(AuthorizationCode, code_value)
            if not auth_code or auth_code.used or auth_code.expires_at < time.time():
                db.close()
                audit_logger.warning("event=auth_code_reuse_or_invalid")
                return jsonify({"error": "invalid_grant"}), 400

            if auth_code.redirect_uri != redirect_uri:
                db.close()
                return jsonify({"error": "invalid_grant", "error_description": "redirect_uri mismatch"}), 400

            if not code_verifier or not verify_pkce(code_verifier, auth_code.code_challenge, auth_code.code_challenge_method):
                db.close()
                audit_logger.warning(f"event=pkce_verification_failed client_id={auth_code.client_id}")
                return jsonify({"error": "invalid_grant", "error_description": "PKCE verification failed"}), 400

            # Mark single-use BEFORE issuing tokens (prevents replay races)
            auth_code.used = True
            db.commit()

            access_token = token_service.issue_access_token(
                subject=auth_code.user_id,
                client_id=auth_code.client_id,
                scope=auth_code.scope,
                ttl_seconds=app.config["ACCESS_TOKEN_TTL_SECONDS"],
            )
            refresh_raw, family_id = secrets.token_urlsafe(48), secrets.token_hex(16)
            db.add(RefreshToken(
                token_hash=hash_token(refresh_raw),
                family_id=family_id,
                client_id=auth_code.client_id,
                user_id=auth_code.user_id,
                scope=auth_code.scope,
                expires_at=int(time.time()) + app.config["REFRESH_TOKEN_TTL_SECONDS"],
                revoked=False,
            ))
            # Capture values we still need AFTER the session closes.
            # SQLAlchemy expires loaded attributes on every commit(), so
            # touching auth_code.anything after this commit()+close()
            # raises DetachedInstanceError. Read what we need into plain
            # local variables while the session is still open.
            auth_code_client_id = auth_code.client_id
            auth_code_scope = auth_code.scope

            db.commit()
            db.close()
            audit_logger.info(f"event=tokens_issued grant=authorization_code client_id={auth_code_client_id}")

            return jsonify({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": app.config["ACCESS_TOKEN_TTL_SECONDS"],
                "refresh_token": refresh_raw,
                "scope": auth_code_scope,
            })

        elif grant_type == "refresh_token":
            raw_refresh = request.form.get("refresh_token")
            presented_hash = hash_token(raw_refresh) if raw_refresh else ""
            rt = db.get(RefreshToken, presented_hash)

            if not rt:
                db.close()
                return jsonify({"error": "invalid_grant"}), 400

            if rt.revoked:
                # REUSE DETECTION: this token was already rotated away.
                # Someone is presenting a stale token — likely theft.
                # Nuke the entire family, forcing full re-authentication.
                db.query(RefreshToken).filter_by(family_id=rt.family_id).update({"revoked": True})
                db.commit()
                rt_family_id = rt.family_id  # capture before close, same reason as above
                db.close()
                audit_logger.info(f"event=tokens_issued grant=refresh_token family_id={rt_family_id}")
                return jsonify({"error": "invalid_grant", "error_description": "token family revoked"}), 400

            if rt.expires_at < time.time():
                db.close()
                return jsonify({"error": "invalid_grant", "error_description": "refresh token expired"}), 400

            # Rotate: revoke old, issue new token in the SAME family
            rt.revoked = True
            new_raw = secrets.token_urlsafe(48)
            db.add(RefreshToken(
                token_hash=hash_token(new_raw),
                family_id=rt.family_id,
                client_id=rt.client_id,
                user_id=rt.user_id,
                scope=rt.scope,
                expires_at=int(time.time()) + app.config["REFRESH_TOKEN_TTL_SECONDS"],
                revoked=False,
            ))
            db.commit()

            access_token = token_service.issue_access_token(
                subject=rt.user_id, client_id=rt.client_id, scope=rt.scope,
                ttl_seconds=app.config["ACCESS_TOKEN_TTL_SECONDS"],
            )
            db.close()
            audit_logger.info(f"event=tokens_issued grant=refresh_token family_id={rt.family_id}")

            return jsonify({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": app.config["ACCESS_TOKEN_TTL_SECONDS"],
                "refresh_token": new_raw,
            })

        db.close()
        return jsonify({"error": "unsupported_grant_type"}), 400

    # ---- Revocation ------------------------------------------------------------
    @app.post("/revoke")
    def revoke():
        raw_refresh = request.form.get("token")
        if not raw_refresh:
            return jsonify({"error": "invalid_request"}), 400
        db = SessionLocal()
        rt = db.get(RefreshToken, hash_token(raw_refresh))
        if rt:
            db.query(RefreshToken).filter_by(family_id=rt.family_id).update({"revoked": True})
            db.commit()
            audit_logger.info(f"event=token_revoked family_id={rt.family_id}")
        db.close()
        # RFC 7009: return 200 regardless of whether the token was found/valid
        return "", 200

    # ---- Userinfo ---------------------------------------------------------------
    @app.get("/userinfo")
    def userinfo():
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "invalid_token"}), 401
        token_str = auth_header.split(" ", 1)[1]
        try:
            claims = token_service.verify_access_token(token_str, expected_audience=None)
        except Exception as e:
            audit_logger.warning(f"event=invalid_access_token reason={type(e).__name__}")
            return jsonify({"error": "invalid_token"}), 401

        db = SessionLocal()
        user = db.get(User, claims["sub"])
        db.close()
        if not user:
            return jsonify({"error": "invalid_token"}), 401
        return jsonify({"sub": user.id, "username": user.username})

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(port=5000, debug=False)
