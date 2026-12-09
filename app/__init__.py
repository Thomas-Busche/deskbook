"""Deskbook – self-hosted, multi-user address book for RustDesk clients."""

import logging
import os
import secrets
from datetime import timedelta

from urllib.parse import urlparse

from flask import Flask, abort, jsonify, render_template, request, send_file, send_from_directory, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

__version__ = "1.6.1"


def _env_bool(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on", "y")


def _load_secret(data_dir):
    """Secret key from the environment, or generated once and kept in the data directory."""
    env_secret = os.environ.get("DESKBOOK_SECRET_KEY")
    if env_secret:
        return env_secret
    path = os.path.join(data_dir, "secret_key")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    secret = secrets.token_urlsafe(48)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(secret)
    return secret


LOGO_NAMES = ("logo.svg", "logo.png", "logo.webp", "logo.jpg", "logo.jpeg")


def _find_logo(config):
    """Optional branding logo: DESKBOOK_LOGO, or logo.svg/png/webp/jpg in the data directory."""
    candidates = [config["BRAND_LOGO"]] if config["BRAND_LOGO"] else [
        os.path.join(config["DATA_DIR"], name) for name in LOGO_NAMES
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return os.path.abspath(path)
    return None


def _brand_link(url, label):
    """Only plain http(s) links are allowed for the branding link."""
    url = (url or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, None
    host = parsed.hostname[4:] if parsed.hostname.startswith("www.") else parsed.hostname
    return url, (label or "").strip() or host


def create_app(test_config=None):
    app = Flask(__name__)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    data_dir = os.environ.get("DESKBOOK_DATA_DIR", "/data")
    app.config.update(
        DATA_DIR=data_dir,
        DATABASE=None,
        APP_TITLE=os.environ.get("DESKBOOK_TITLE", "Deskbook"),
        TIMEZONE=os.environ.get("TZ", "Europe/Berlin"),
        TRUST_PROXY=_env_bool("DESKBOOK_TRUST_PROXY", False),
        ADMIN_USERNAME=os.environ.get("DESKBOOK_ADMIN_USERNAME", "admin"),
        ADMIN_PASSWORD=os.environ.get("DESKBOOK_ADMIN_PASSWORD"),
        LOGIN_MAX_FAILS_USER=int(os.environ.get("DESKBOOK_LOGIN_MAX_FAILS_USER", "5")),
        LOGIN_MAX_FAILS_IP=int(os.environ.get("DESKBOOK_LOGIN_MAX_FAILS_IP", "20")),
        LOGIN_MAX_FAILS_USER_TOTAL=int(os.environ.get("DESKBOOK_LOGIN_MAX_FAILS_USER_TOTAL", "30")),
        LOGIN_WINDOW_MINUTES=int(os.environ.get("DESKBOOK_LOGIN_WINDOW_MINUTES", "15")),
        PASSWORD_MIN_LENGTH=int(os.environ.get("DESKBOOK_PASSWORD_MIN_LENGTH", "10")),
        SESSION_COOKIE_NAME="deskbook_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_env_bool("DESKBOOK_SECURE_COOKIES", True),
        # Without "remember me" a login lasts until the browser closes, at most SESSION_HOURS.
        SESSION_HOURS=int(os.environ.get("DESKBOOK_SESSION_HOURS", "12")),
        REMEMBER_DAYS=int(os.environ.get("DESKBOOK_REMEMBER_DAYS", "30")),
        PERMANENT_SESSION_LIFETIME=timedelta(days=int(os.environ.get("DESKBOOK_REMEMBER_DAYS", "30"))),
        BRAND_LOGO=os.environ.get("DESKBOOK_LOGO"),
        BRAND_URL=os.environ.get("DESKBOOK_BRAND_URL"),
        BRAND_LABEL=os.environ.get("DESKBOOK_BRAND_LABEL"),
        # Online status: hbbs host and its NAT-test port (main port - 1). Unset = feature off.
        RUSTDESK_HOST=os.environ.get("DESKBOOK_RUSTDESK_HOST", "").strip() or None,
        RUSTDESK_PORT=int(os.environ.get("DESKBOOK_RUSTDESK_PORT", "21115")),
        # Activity log entries older than this are deleted automatically; 0 keeps them forever.
        AUDIT_RETENTION_DAYS=max(0, int(os.environ.get("DESKBOOK_AUDIT_RETENTION_DAYS", "90"))),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        TESTING=False,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["DATABASE"]:
        app.config["DATABASE"] = os.path.join(app.config["DATA_DIR"], "deskbook.sqlite3")

    os.makedirs(app.config["DATA_DIR"], exist_ok=True)
    app.secret_key = app.config.get("SECRET_KEY") or _load_secret(app.config["DATA_DIR"])

    logo_path = _find_logo(app.config)
    brand_url, brand_label = _brand_link(app.config["BRAND_URL"], app.config["BRAND_LABEL"])

    if app.config["SESSION_COOKIE_SECURE"] and app.config["SESSION_COOKIE_NAME"] == "deskbook_session":
        # __Host- cookies are only accepted over HTTPS, for this exact host and path.
        app.config["SESSION_COOKIE_NAME"] = "__Host-deskbook_session"

    if app.config["TRUST_PROXY"]:
        # Exactly one proxy (nginx) in front: trust only the address it appends.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    from . import admin, auth, db, filters, housekeeping, views

    db.init_app(app)
    auth.init_app(app)
    housekeeping.init_app(app)
    filters.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(views.bp)
    app.register_blueprint(admin.bp)

    @app.after_request
    def security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.is_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        if response.mimetype == "text/html":
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/healthz")
    def healthz():
        db.get_db().execute("SELECT 1").fetchone()
        return {"status": "ok"}

    @app.get("/manifest.webmanifest")
    def manifest():
        """Web app manifest, so phones and desktops can install Deskbook as an app."""
        title = app.config["APP_TITLE"]
        icon = lambda name, size, purpose="any": {  # noqa: E731
            "src": url_for("static", filename=name), "sizes": size, "type": "image/png", "purpose": purpose,
        }
        resp = jsonify(
            id="/",
            name=title,
            short_name=title[:12],
            description="Adressbuch für RustDesk",
            lang="de",
            start_url="/",
            scope="/",
            display="standalone",
            background_color="#0a1322",
            theme_color="#0a1322",
            icons=[
                icon("icon-192.png", "192x192"),
                icon("icon-512.png", "512x512"),
                icon("icon-maskable-512.png", "512x512", "maskable"),
            ],
        )
        resp.mimetype = "application/manifest+json"
        resp.cache_control.max_age = 3600
        return resp

    @app.get("/sw.js")
    def service_worker():
        # Served from the root so the worker may control the whole site.
        resp = send_from_directory(app.static_folder, "sw.js", mimetype="text/javascript", max_age=0)
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    @app.get("/brand/logo")
    def brand_logo():
        if not logo_path:
            abort(404)
        return send_file(logo_path, max_age=86400)

    @app.errorhandler(400)
    def bad_request(e):
        from werkzeug.exceptions import BadRequest

        message = getattr(e, "description", None)
        if not message or message == BadRequest.description:
            message = "Die Anfrage war ungültig."
        return render_template("error.html", code=400, message=message), 400

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("error.html", code=403, message="Dafür fehlt dir die Berechtigung."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("error.html", code=404, message="Diese Seite gibt es nicht."), 404

    @app.errorhandler(413)
    def too_large(_e):
        return render_template("error.html", code=413, message="Die Datei ist zu groß (max. 2 MB)."), 413

    @app.context_processor
    def inject_globals():
        return {
            "app_title": app.config["APP_TITLE"],
            "app_version": __version__,
            "brand_logo": bool(logo_path),
            "brand_url": brand_url,
            "brand_label": brand_label,
        }

    return app
