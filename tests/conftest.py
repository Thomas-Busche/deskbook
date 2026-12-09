import re

import pytest

from app import create_app
from app.db import connect
from werkzeug.security import generate_password_hash

ADMIN_PASSWORD = "admin-passwort-123"


@pytest.fixture()
def app(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATA_DIR": str(tmp_path),
            "DATABASE": str(tmp_path / "test.sqlite3"),
            "SECRET_KEY": "test-secret",
            "SESSION_COOKIE_SECURE": False,
            "ADMIN_PASSWORD": ADMIN_PASSWORD,
        }
    )
    yield app


@pytest.fixture()
def client(app):
    return app.test_client()


def make_user(app, username, role="editor", password="benutzer-passwort-1", must_change=0):
    conn = connect(app.config["DATABASE"])
    cur = conn.execute(
        "INSERT INTO users (username, password_hash, role, must_change_password) VALUES (?, ?, ?, ?)",
        (username, generate_password_hash(password), role, must_change),
    )
    conn.commit()
    conn.close()
    return cur.lastrowid


def csrf_of(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, f"no csrf token on {path}"
    return match.group(1)


def login(client, username, password):
    token = csrf_of(client, "/login")
    return client.post("/login", data={"username": username, "password": password, "csrf_token": token})


class Session:
    """A logged-in test client with a helper for CSRF-protected POSTs."""

    def __init__(self, client, username, password):
        self.client = client
        resp = login(client, username, password)
        assert resp.status_code == 302, resp.get_data(as_text=True)
        self.token = csrf_of(client, "/account")

    def get(self, path, **kw):
        return self.client.get(path, **kw)

    def post(self, path, data=None, **kw):
        data = dict(data or {})
        data["csrf_token"] = self.token
        return self.client.post(path, data=data, **kw)


@pytest.fixture()
def admin(app):
    return Session(app.test_client(), "admin", ADMIN_PASSWORD)


def query(app, sql, params=()):
    conn = connect(app.config["DATABASE"])
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return rows
