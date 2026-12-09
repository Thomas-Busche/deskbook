"""Login (with optional two-factor), logout, sessions, CSRF protection and the account page."""

import functools
import hashlib
import hmac
import secrets
import time
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from . import totp
from .db import audit, get_db

bp = Blueprint("auth", __name__)

# Compared against when a username does not exist, so a failed lookup costs the same time.
_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(16))

# Endpoints a user who must change their password may still reach.
_PASSWORD_CHANGE_ALLOWED = {"auth.account", "auth.change_password", "auth.logout", "static", "healthz", "manifest", "service_worker", "brand_logo"}

# How long the second login step may take after the password was accepted.
_PENDING_SECONDS = 300
_MAX_2FA_FAILS = 5
_MAX_PASSWORD_CHECK_FAILS = 5
# How often the "last seen" time of a session is written.
_TOUCH_SECONDS = 300


def init_app(app):
    app.before_request(load_user)
    app.before_request(check_csrf)
    app.before_request(enforce_password_change)
    app.context_processor(lambda: {"csrf_token": csrf_token})


def csrf_token():
    token = session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf"] = token
    return token


def check_csrf():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    expected = session.get("csrf")
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
    if not expected or not hmac.compare_digest(expected.encode(), sent.encode()):
        abort(400, description="Ungültiges Formular-Token. Bitte die Seite neu laden.")


def _session_max_age():
    cfg = current_app.config
    return cfg["REMEMBER_DAYS"] * 86400 if session.get("remember") else cfg["SESSION_HOURS"] * 3600


def _token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def load_user():
    g.user = None
    g.session_id = None
    uid = session.get("uid")
    if uid is None:
        return
    now = time.time()
    if now - session.get("login_at", 0) > _session_max_age():
        session.clear()
        return
    db = get_db()
    token = session.get("sid")
    row = (
        db.execute("SELECT * FROM sessions WHERE token_hash = ? AND user_id = ?", (_token_hash(token), uid)).fetchone()
        if isinstance(token, str)
        else None
    )
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if (
        row is None
        or user is None
        or not user["active"]
        or user["session_version"] != session.get("sv")
        or row["sv"] != user["session_version"]
    ):
        if row is not None:
            db.execute("DELETE FROM sessions WHERE id = ?", (row["id"],))
            db.commit()
        session.clear()
        return
    if now - row["last_seen"] > _TOUCH_SECONDS:
        db.execute("UPDATE sessions SET last_seen = ?, ip = ? WHERE id = ?", (now, request.remote_addr, row["id"]))
        db.commit()
    g.user = user
    g.session_id = row["id"]


def enforce_password_change():
    if g.user is not None and g.user["must_change_password"]:
        if request.endpoint not in _PASSWORD_CHANGE_ALLOWED:
            flash("Bitte lege zuerst ein eigenes Passwort fest.", "warning")
            return redirect(url_for("auth.account"))
    return None


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login", next=request.full_path if request.method == "GET" else None))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @functools.wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def validate_password(password, username=""):
    """Return an error message, or None if the password is acceptable."""
    min_len = current_app.config["PASSWORD_MIN_LENGTH"]
    if len(password) < min_len:
        return f"Das Passwort muss mindestens {min_len} Zeichen lang sein."
    if len(password) > 256:
        return "Das Passwort ist zu lang."
    if username and password.lower() == username.lower():
        return "Das Passwort darf nicht dem Benutzernamen entsprechen."
    return None


# --- brute-force protection -------------------------------------------------------------


def _window_start():
    return time.time() - current_app.config["LOGIN_WINDOW_MINUTES"] * 60


def _fail_count(key):
    return get_db().execute(
        "SELECT COUNT(*) FROM login_attempts WHERE key = ? AND ts > ?", (key, _window_start())
    ).fetchone()[0]


def _claim(limits):
    """Count an attempt *before* checking it, so parallel requests cannot slip under a limit.

    limits maps key -> maximum attempts in the window. The attempt is stored and committed
    first; then every key is counted including it. Returns (row_ids, over_limit). A request
    over the limit removes its own rows again, so being locked out does not extend the lock.
    """
    db = get_db()
    now = time.time()
    db.execute("DELETE FROM login_attempts WHERE ts < ?", (now - 24 * 3600,))
    ids = [db.execute("INSERT INTO login_attempts (key, ts) VALUES (?, ?)", (key, now)).lastrowid for key in limits]
    db.commit()
    over = any(_fail_count(key) > limit for key, limit in limits.items())
    if over:
        _release(ids)
    return ids, over


def _release(ids):
    """Forget attempts that turned out to be successful (or were rejected as locked)."""
    db = get_db()
    db.executemany("DELETE FROM login_attempts WHERE id = ?", [(i,) for i in ids])
    db.commit()


def _login_limits(username, ip):
    cfg = current_app.config
    name = username.lower()
    return {
        "ip:" + ip: cfg["LOGIN_MAX_FAILS_IP"],
        # Per user and IP: a stranger cannot lock the real user out from another address.
        f"userip:{name}|{ip}": cfg["LOGIN_MAX_FAILS_USER"],
        # Per user overall, much higher: stops distributed guessing against one account.
        "user:" + name: cfg["LOGIN_MAX_FAILS_USER_TOTAL"],
    }


def check_current_password(user, password):
    """Verify the password of a logged-in user, with a limit against guessing in a hijacked session.

    Returns None if correct, otherwise an error message.
    """
    ids, over = _claim({f"pw:{user['id']}": _MAX_PASSWORD_CHECK_FAILS})
    if over:
        return f"Zu viele falsche Passwörter. Bitte warte {current_app.config['LOGIN_WINDOW_MINUTES']} Minuten."
    if not check_password_hash(user["password_hash"], password):
        audit("account.password_failed", "Falsches Passwort bei einer Kontoänderung")
        get_db().commit()
        return "Das Passwort ist falsch."
    _release(ids)
    return None


def _safe_next(target):
    """Only allow local paths as a target after login (no other hosts, no control characters)."""
    fallback = url_for("views.index")
    if not target or len(target) > 512 or not target.startswith("/") or target.startswith("//"):
        return fallback
    if "\\" in target or any(ord(c) < 0x20 or ord(c) == 0x7F for c in target):
        return fallback
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return fallback
    return target


def start_session(user, remember):
    """Begin a new server-side session for user in this browser."""
    db = get_db()
    now = time.time()
    db.execute(
        "DELETE FROM sessions WHERE created_at < ? OR (user_id = ? AND sv != ?)",
        (now - current_app.config["REMEMBER_DAYS"] * 86400, user["id"], user["session_version"]),
    )
    token = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO sessions (token_hash, user_id, sv, remember, created_at, last_seen, ip, user_agent) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            _token_hash(token),
            user["id"],
            user["session_version"],
            int(bool(remember)),
            now,
            now,
            request.remote_addr,
            (request.headers.get("User-Agent") or "")[:300],
        ),
    )
    session.clear()
    session.permanent = bool(remember)
    session["uid"] = user["id"]
    session["sid"] = token
    session["sv"] = user["session_version"]
    session["remember"] = bool(remember)
    session["login_at"] = now
    session["csrf"] = secrets.token_urlsafe(32)


def end_other_sessions(user_id):
    """Invalidate every other session of a user; this browser stays signed in."""
    db = get_db()
    db.execute("UPDATE users SET session_version = session_version + 1 WHERE id = ?", (user_id,))
    new_sv = db.execute("SELECT session_version FROM users WHERE id = ?", (user_id,)).fetchone()[0]
    db.execute("DELETE FROM sessions WHERE user_id = ? AND id != ?", (user_id, g.get("session_id") or -1))
    db.execute("UPDATE sessions SET sv = ? WHERE id = ?", (new_sv, g.get("session_id") or -1))
    session["sv"] = new_sv


def clear_login_locks(user, password_checks=False):
    """Forget failed logins (all IPs) and 2FA attempts of a user; optionally also failed password checks."""
    name = user["username"].lower()
    prefix = f"userip:{name}|"
    keys = ["user:" + name, f"2fa:{user['id']}"] + ([f"pw:{user['id']}"] if password_checks else [])
    get_db().execute(
        f"DELETE FROM login_attempts WHERE key IN ({', '.join('?' * len(keys))}) OR substr(key, 1, ?) = ?",
        (*keys, len(prefix), prefix),
    )


def _complete_login(user, remember, method):
    db = get_db()
    clear_login_locks(user)
    db.execute("UPDATE users SET last_login_at = datetime('now') WHERE id = ?", (user["id"],))
    audit("login", method + (", angemeldet bleiben" if remember else ""), user=user)
    start_session(user, remember)
    db.commit()


# --- login, second step, logout ----------------------------------------------------------


@bp.route("/login", methods=("GET", "POST"))
def login():
    if g.user is not None:
        return redirect(url_for("views.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "1"
        next_url = request.args.get("next")
        ip = request.remote_addr or "unknown"
        db = get_db()
        attempt_ids, locked = _claim(_login_limits(username, ip))
        if locked:
            flash(
                "Zu viele fehlgeschlagene Anmeldungen. Bitte warte "
                f"{current_app.config['LOGIN_WINDOW_MINUTES']} Minuten.",
                "error",
            )
            return render_template("login.html", username=username, remember=remember), 429
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        valid = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
        if not user or not valid or not user["active"]:
            # Only names of existing accounts go to the log: a password typed into the
            # username field must not end up in the activity log.
            audit("login.failed", f"Benutzer '{user['username']}'" if user else "Unbekannter Benutzername", user=None)
            db.commit()
            flash("Benutzername oder Passwort ist falsch.", "error")
            return render_template("login.html", username=username, remember=remember), 401
        _release(attempt_ids)
        if user["totp_secret"]:
            session.clear()
            session["pending_uid"] = user["id"]
            session["pending_sv"] = user["session_version"]
            session["pending_at"] = time.time()
            session["pending_remember"] = remember
            session["pending_next"] = next_url
            session["csrf"] = secrets.token_urlsafe(32)
            return redirect(url_for("auth.login_2fa"))
        _complete_login(user, remember, "Passwort")
        return redirect(_safe_next(next_url))
    return render_template("login.html", username="", remember=False)


def _pending_user():
    uid = session.get("pending_uid")
    if uid is None or time.time() - session.get("pending_at", 0) > _PENDING_SECONDS:
        return None
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if user is None or not user["active"] or not user["totp_secret"] or user["session_version"] != session.get("pending_sv"):
        return None
    return user


@bp.route("/login/2fa", methods=("GET", "POST"))
def login_2fa():
    user = _pending_user()
    if user is None:
        session.clear()
        flash("Bitte melde dich erneut an.", "info")
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        db = get_db()
        ip = request.remote_addr or "unknown"
        attempt_ids, locked = _claim(
            {f"2fa:{user['id']}": _MAX_2FA_FAILS, "ip:" + ip: current_app.config["LOGIN_MAX_FAILS_IP"]}
        )
        if locked:
            session.clear()
            flash("Zu viele falsche Codes. Bitte warte und melde dich erneut an.", "error")
            return redirect(url_for("auth.login"))
        code = request.form.get("code", "").strip()
        method = None
        step = totp.verify(user["totp_secret"], code, user["totp_last_step"])
        if step is not None:
            # Atomic: of two parallel requests with the same code only one gets through.
            used = db.execute(
                "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?", (step, user["id"], step)
            ).rowcount
            db.commit()
            if used == 1:
                method = "Passwort + 2FA-Code"
        else:
            recovery = totp.normalize_recovery_code(code)
            if recovery:
                for row in db.execute(
                    "SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (user["id"],)
                ).fetchall():
                    if check_password_hash(row["code_hash"], recovery):
                        used = db.execute(
                            "UPDATE recovery_codes SET used_at = datetime('now') WHERE id = ? AND used_at IS NULL",
                            (row["id"],),
                        ).rowcount
                        db.commit()
                        if used == 1:
                            method = "Passwort + Wiederherstellungscode"
                        break
        if method is None:
            audit("login.2fa_failed", "Falscher 2FA-Code", user=user)
            db.commit()
            flash("Der Code ist falsch oder abgelaufen.", "error")
            return render_template("login_2fa.html"), 401
        _release(attempt_ids)
        remember = session.get("pending_remember", False)
        next_url = session.get("pending_next")
        _complete_login(user, remember, method)
        if method.endswith("Wiederherstellungscode"):
            left = db.execute(
                "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (user["id"],)
            ).fetchone()[0]
            flash(f"Wiederherstellungscode verwendet. Es sind noch {left} übrig.", "warning")
        return redirect(_safe_next(next_url))
    return render_template("login_2fa.html")


@bp.post("/logout")
def logout():
    if g.user is not None:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE id = ?", (g.session_id,))
        audit("logout")
        db.commit()
    session.clear()
    flash("Du wurdest abgemeldet.", "info")
    return redirect(url_for("auth.login"))


# --- own account -------------------------------------------------------------------------


def _recovery_left(user_id):
    return get_db().execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL", (user_id,)
    ).fetchone()[0]


@bp.route("/account", methods=("GET", "POST"))
@login_required
def account():
    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()[:100]
        db = get_db()
        db.execute("UPDATE users SET display_name = ? WHERE id = ?", (display_name, g.user["id"]))
        audit("account.update", "Anzeigename geändert")
        db.commit()
        flash("Gespeichert.", "success")
        return redirect(url_for("auth.account"))
    sessions = get_db().execute(
        "SELECT * FROM sessions WHERE user_id = ? AND sv = ? ORDER BY last_seen DESC",
        (g.user["id"], g.user["session_version"]),
    ).fetchall()
    return render_template(
        "account.html",
        recovery_left=_recovery_left(g.user["id"]),
        sessions=[dict(s, device=describe_user_agent(s["user_agent"])) for s in sessions],
    )


def describe_user_agent(ua):
    """A short, human readable 'Browser on system' from a User-Agent header."""
    ua = ua or ""
    browser = next(
        (name for token, name in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
                                  ("Chrome/", "Chrome"), ("Safari/", "Safari")) if token in ua),
        "Unbekannter Browser",
    )
    system = next(
        (name for token, name in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iPhone"),
                                  ("iPad", "iPad"), ("Mac OS X", "macOS"), ("Linux", "Linux")) if token in ua),
        "unbekanntes System",
    )
    return f"{browser} auf {system}"


@bp.post("/account/sessions/<int:session_id>/end")
@login_required
def end_session(session_id):
    db = get_db()
    if session_id == g.session_id:
        return logout()
    db.execute("DELETE FROM sessions WHERE id = ? AND user_id = ?", (session_id, g.user["id"]))
    audit("account.session_end", "Ein angemeldetes Gerät abgemeldet")
    db.commit()
    flash("Das Gerät wurde abgemeldet.", "success")
    return redirect(url_for("auth.account"))


@bp.post("/account/sessions/end-others")
@login_required
def end_other_sessions_view():
    db = get_db()
    end_other_sessions(g.user["id"])
    audit("account.session_end", "Alle anderen Geräte abgemeldet")
    db.commit()
    flash("Alle anderen Geräte wurden abgemeldet.", "success")
    return redirect(url_for("auth.account"))


@bp.post("/account/password")
@login_required
def change_password():
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    repeat = request.form.get("new_password_repeat", "")
    db = get_db()
    if (error := check_current_password(g.user, current)) is not None:
        flash(error.replace("Das Passwort", "Das aktuelle Passwort"), "error")
    elif new != repeat:
        flash("Die neuen Passwörter stimmen nicht überein.", "error")
    elif new == current:
        flash("Das neue Passwort muss sich vom alten unterscheiden.", "error")
    elif (error := validate_password(new, g.user["username"])) is not None:
        flash(error, "error")
    else:
        db.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
            (generate_password_hash(new), g.user["id"]),
        )
        # Other sessions end; this one continues.
        end_other_sessions(g.user["id"])
        audit("account.password", "Eigenes Passwort geändert")
        db.commit()
        flash("Dein Passwort wurde geändert.", "success")
        return redirect(url_for("views.index"))
    return redirect(url_for("auth.account"))


def _store_recovery_codes(user_id):
    codes = totp.new_recovery_codes()
    db = get_db()
    db.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
    db.executemany(
        "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)",
        [(user_id, generate_password_hash(c)) for c in codes],
    )
    return codes


@bp.route("/account/2fa/setup", methods=("GET", "POST"))
@login_required
def totp_setup():
    db = get_db()
    if g.user["totp_secret"]:
        flash("Die Zwei-Faktor-Anmeldung ist bereits eingerichtet.", "info")
        return redirect(url_for("auth.account"))
    secret = g.user["totp_pending_secret"]
    if not secret:
        secret = totp.new_secret()
        db.execute("UPDATE users SET totp_pending_secret = ? WHERE id = ?", (secret, g.user["id"]))
        db.commit()
    if request.method == "POST":
        password = request.form.get("current_password", "")
        step = totp.verify(secret, request.form.get("code", ""))
        if (error := check_current_password(g.user, password)) is not None:
            flash(error, "error")
        elif step is None:
            flash("Der Code passt nicht. Prüfe die Uhrzeit auf dem Handy und versuche den nächsten Code.", "error")
        else:
            db.execute(
                "UPDATE users SET totp_secret = ?, totp_pending_secret = NULL, totp_last_step = ? WHERE id = ?",
                (secret, step, g.user["id"]),
            )
            codes = _store_recovery_codes(g.user["id"])
            # Someone who knew the password and is still signed in elsewhere is thrown out.
            end_other_sessions(g.user["id"])
            audit("account.2fa_enable", "Zwei-Faktor-Anmeldung eingerichtet")
            db.commit()
            return render_template("recovery_codes.html", codes=codes, first=True)
    uri = totp.provisioning_uri(secret, g.user["username"], current_app.config["APP_TITLE"])
    return render_template(
        "totp_setup.html", qr=totp.qr_data_uri(uri), secret=totp.format_secret(secret)
    )


@bp.post("/account/2fa/recovery")
@login_required
def totp_recovery():
    if not g.user["totp_secret"]:
        abort(400)
    if (error := check_current_password(g.user, request.form.get("current_password", ""))) is not None:
        flash(error, "error")
        return redirect(url_for("auth.account"))
    codes = _store_recovery_codes(g.user["id"])
    audit("account.2fa_recovery", "Neue Wiederherstellungscodes erzeugt")
    get_db().commit()
    return render_template("recovery_codes.html", codes=codes, first=False)


@bp.post("/account/2fa/disable")
@login_required
def totp_disable():
    if not g.user["totp_secret"]:
        abort(400)
    db = get_db()
    if (error := check_current_password(g.user, request.form.get("current_password", ""))) is not None:
        flash(error, "error")
    elif totp.verify(g.user["totp_secret"], request.form.get("code", ""), g.user["totp_last_step"]) is None:
        flash("Der 2FA-Code ist falsch.", "error")
    else:
        db.execute(
            "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL, totp_last_step = 0 WHERE id = ?",
            (g.user["id"],),
        )
        db.execute("DELETE FROM recovery_codes WHERE user_id = ?", (g.user["id"],))
        end_other_sessions(g.user["id"])
        audit("account.2fa_disable", "Zwei-Faktor-Anmeldung abgeschaltet")
        db.commit()
        flash("Die Zwei-Faktor-Anmeldung ist abgeschaltet.", "success")
    return redirect(url_for("auth.account"))
