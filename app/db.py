"""SQLite storage, schema migrations and small helpers."""

import logging
import secrets
import sqlite3

from flask import current_app, g, has_request_context, request
from werkzeug.security import generate_password_hash

log = logging.getLogger("deskbook")

# Each entry is one schema version. Never edit an applied migration; append a new one.
MIGRATIONS = [
    """
    CREATE TABLE users (
        id                   INTEGER PRIMARY KEY,
        username             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
        display_name         TEXT    NOT NULL DEFAULT '',
        password_hash        TEXT    NOT NULL,
        role                 TEXT    NOT NULL CHECK (role IN ('admin', 'editor', 'viewer')),
        active               INTEGER NOT NULL DEFAULT 1,
        must_change_password INTEGER NOT NULL DEFAULT 0,
        session_version      INTEGER NOT NULL DEFAULT 1,
        created_at           TEXT    NOT NULL DEFAULT (datetime('now')),
        last_login_at        TEXT
    );

    CREATE TABLE groups (
        id          INTEGER PRIMARY KEY,
        name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
        description TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE group_members (
        group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
        user_id  INTEGER NOT NULL REFERENCES users(id)  ON DELETE CASCADE,
        PRIMARY KEY (group_id, user_id)
    );

    CREATE TABLE books (
        id          INTEGER PRIMARY KEY,
        owner_id    INTEGER NOT NULL REFERENCES users(id),
        name        TEXT    NOT NULL,
        description TEXT    NOT NULL DEFAULT '',
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        updated_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX idx_books_owner ON books(owner_id);

    CREATE TABLE book_shares (
        id         INTEGER PRIMARY KEY,
        book_id    INTEGER NOT NULL REFERENCES books(id)  ON DELETE CASCADE,
        user_id    INTEGER          REFERENCES users(id)  ON DELETE CASCADE,
        group_id   INTEGER          REFERENCES groups(id) ON DELETE CASCADE,
        permission TEXT    NOT NULL CHECK (permission IN ('read', 'write')),
        created_at TEXT    NOT NULL DEFAULT (datetime('now')),
        CHECK ((user_id IS NULL) <> (group_id IS NULL)),
        UNIQUE (book_id, user_id),
        UNIQUE (book_id, group_id)
    );
    CREATE INDEX idx_shares_user  ON book_shares(user_id);
    CREATE INDEX idx_shares_group ON book_shares(group_id);

    CREATE TABLE entries (
        id         INTEGER PRIMARY KEY,
        book_id    INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
        device_id  TEXT    NOT NULL,
        name       TEXT    NOT NULL,
        tags       TEXT    NOT NULL DEFAULT '',
        note       TEXT    NOT NULL DEFAULT '',
        created_at TEXT    NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT    NOT NULL DEFAULT (datetime('now')),
        updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
        UNIQUE (book_id, device_id)
    );
    CREATE INDEX idx_entries_book ON entries(book_id);

    CREATE TABLE audit_log (
        id       INTEGER PRIMARY KEY,
        ts       TEXT NOT NULL DEFAULT (datetime('now')),
        user_id  INTEGER,
        username TEXT,
        action   TEXT NOT NULL,
        detail   TEXT NOT NULL DEFAULT '',
        ip       TEXT
    );
    CREATE INDEX idx_audit_ts ON audit_log(ts);

    CREATE TABLE login_attempts (
        id  INTEGER PRIMARY KEY,
        key TEXT NOT NULL,
        ts  REAL NOT NULL
    );
    CREATE INDEX idx_login_attempts_key ON login_attempts(key, ts);
    """,
    # 2: two-factor authentication
    """
    ALTER TABLE users ADD COLUMN totp_secret TEXT;
    ALTER TABLE users ADD COLUMN totp_pending_secret TEXT;
    ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

    CREATE TABLE recovery_codes (
        id        INTEGER PRIMARY KEY,
        user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT    NOT NULL,
        used_at   TEXT
    );
    CREATE INDEX idx_recovery_codes_user ON recovery_codes(user_id);
    """,
    # 3: settings changed in the web interface (override the environment)
    """
    CREATE TABLE settings (
        key        TEXT PRIMARY KEY,
        value      TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL
    );
    """,
    # 4: server-side sessions, so a logout or "sign out other devices" really ends a session
    """
    CREATE TABLE sessions (
        id         INTEGER PRIMARY KEY,
        token_hash TEXT    NOT NULL UNIQUE,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        sv         INTEGER NOT NULL,
        remember   INTEGER NOT NULL DEFAULT 0,
        created_at REAL    NOT NULL,
        last_seen  REAL    NOT NULL,
        ip         TEXT,
        user_agent TEXT
    );
    CREATE INDEX idx_sessions_user ON sessions(user_id);
    """,
]


def connect(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def migrate(conn):
    conn.execute("PRAGMA journal_mode = WAL")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    for number, script in enumerate(MIGRATIONS[version:], start=version + 1):
        log.info("Applying database migration %s", number)
        conn.executescript("BEGIN;" + script + f"PRAGMA user_version = {number}; COMMIT;")


def ensure_admin(app, conn):
    """Create the first administrator on an empty database."""
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        return
    username = app.config["ADMIN_USERNAME"]
    password = app.config["ADMIN_PASSWORD"]
    generated = not password
    if generated:
        password = secrets.token_urlsafe(12)
    conn.execute(
        "INSERT INTO users (username, display_name, password_hash, role, must_change_password) "
        "VALUES (?, ?, ?, 'admin', ?)",
        (username, "Administrator", generate_password_hash(password), 1 if generated else 0),
    )
    conn.execute(
        "INSERT INTO audit_log (username, action, detail) VALUES (?, 'user.create', ?)",
        ("system", f"Erster Administrator '{username}' angelegt"),
    )
    conn.commit()
    if generated:
        log.warning("=" * 60)
        log.warning("Erster Administrator angelegt: Benutzer '%s', Passwort '%s'", username, password)
        log.warning("Das Passwort muss bei der ersten Anmeldung geändert werden.")
        log.warning("=" * 60)
    else:
        log.info("Erster Administrator '%s' aus DESKBOOK_ADMIN_PASSWORD angelegt", username)


def init_app(app):
    app.teardown_appcontext(close_db)
    conn = connect(app.config["DATABASE"])
    try:
        migrate(conn)
        ensure_admin(app, conn)
    finally:
        conn.close()


def audit(action, detail="", user=None):
    """Record an event. Uses the logged-in user unless another one is given."""
    if user is None:
        user = g.get("user")
    ip = request.remote_addr if has_request_context() else None
    get_db().execute(
        "INSERT INTO audit_log (user_id, username, action, detail, ip) VALUES (?, ?, ?, ?, ?)",
        (user["id"] if user else None, user["username"] if user else None, action, detail, ip),
    )
