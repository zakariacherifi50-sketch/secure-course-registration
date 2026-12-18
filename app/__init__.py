"""Secure Course Registration System (CRS) - application factory.

Security notes (see docs/03_architecture.md):
- All configuration secrets come from environment variables, never from source code.
- Every request passes through a central authentication/authorization gate
  (app.authz.enforce_access) - deny by default.
- Errors return generic pages; details go only to the server log with a request id.
"""
import logging
import os
import secrets
import uuid

from flask import Flask, g, render_template, request

from . import audit, authz, db


def _load_config(app: Flask, test_config: dict | None) -> None:
    env = os.environ.get("APP_ENV", "production")
    app.config.update(
        APP_ENV=env,
        DATABASE=os.environ.get("DATABASE_PATH", os.path.join(app.instance_path, "crs.sqlite3")),
        # Session cookie hardening (REQ-SEC-04)
        SESSION_COOKIE_NAME="crs_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=env == "production",
        SESSION_COOKIE_SAMESITE="Strict",
        # Request size limit (REQ-SEC-07)
        MAX_CONTENT_LENGTH=16 * 1024,
        IDLE_TIMEOUT_MIN=int(os.environ.get("IDLE_TIMEOUT_MIN", "15")),
        ABSOLUTE_TIMEOUT_MIN=int(os.environ.get("ABSOLUTE_TIMEOUT_MIN", "480")),
        LOGIN_MAX_FAILURES=5,
        LOGIN_LOCK_MIN=15,
        IP_MAX_ATTEMPTS=30,
    )
    secret = os.environ.get("SECRET_KEY")
    audit_key = os.environ.get("AUDIT_HMAC_KEY")
    if test_config:
        app.config.update(test_config)
        secret = app.config.get("SECRET_KEY", secret)
        audit_key = app.config.get("AUDIT_HMAC_KEY", audit_key)
    if env == "production" and not (test_config) and (not secret or not audit_key):
        # Fail secure: never start production with missing/default secrets (REQ-SEC-09)
        raise RuntimeError("SECRET_KEY and AUDIT_HMAC_KEY must be set in production")
    # Development/testing: ephemeral random keys (never hard-coded)
    app.config["SECRET_KEY"] = secret or secrets.token_hex(32)
    app.config["AUDIT_HMAC_KEY"] = audit_key or secrets.token_hex(32)


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    _load_config(app, test_config)
    db_dir = os.path.dirname(os.path.abspath(app.config["DATABASE"]))
    os.makedirs(db_dir, exist_ok=True)  # only the data directory is written (read-only rootfs friendly)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    db.init_app(app)
    # Behind a TLS reverse proxy: trust exactly N X-Forwarded-* hops (never more)
    n_proxies = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))
    if n_proxies > 0:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n_proxies, x_proto=n_proxies)
    app.jinja_env.globals["csrf_token"] = authz.csrf_token

    @app.before_request
    def _request_id():
        g.request_id = uuid.uuid4().hex[:16]

    # Central gate: authentication + deny-by-default authorization
    app.before_request(authz.enforce_access)

    @app.after_request
    def _security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if app.config["SESSION_COOKIE_SECURE"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers.pop("Server", None)
        return resp

    from .auth import bp as auth_bp
    from .routes import bp as main_bp
    from .admin import bp as admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(admin_bp)

    # Generic, safe error pages (REQ-SEC-08)
    def _err(code: int, title: str):
        return render_template("error.html", code=code, title=title,
                               request_id=getattr(g, "request_id", "-")), code

    @app.errorhandler(400)
    def bad_request(_e):
        return _err(400, "Bad request")

    @app.errorhandler(403)
    def forbidden(_e):
        return _err(403, "Access denied")

    @app.errorhandler(404)
    def not_found(_e):
        return _err(404, "Not found")

    @app.errorhandler(405)
    def not_allowed(_e):
        return _err(405, "Method not allowed")

    @app.errorhandler(413)
    def too_large(_e):
        return _err(413, "Request too large")

    @app.errorhandler(429)
    def too_many(_e):
        return _err(429, "Too many requests")

    @app.errorhandler(Exception)
    def unhandled(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return _err(e.code or 500, e.name)
        app.logger.exception("Unhandled error request_id=%s", getattr(g, "request_id", "-"))
        try:
            audit.log_event("server.error", outcome="error", details={"type": type(e).__name__})
        except Exception:  # never let audit failure leak details to the client
            app.logger.warning("Audit logging of server error failed request_id=%s",
                               getattr(g, "request_id", "-"), exc_info=True)
        return _err(500, "Internal error")

    return app
