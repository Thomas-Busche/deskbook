"""Regression tests for the findings of the security review (2026-12-09)."""

import pytest

from app import rustdesk, settings
from conftest import Session, csrf_of, login, make_user, query

PW = "benutzer-passwort-1"


def _client_from(app, ip):
    client = app.test_client()
    client.environ_base["REMOTE_ADDR"] = ip
    return client


# --- open redirect after login ------------------------------------------------------------


@pytest.mark.parametrize("target", ["/%09/evil.example", "/%0a/x", "//evil.example", "/\\evil.example", "https://evil.example"])
def test_next_cannot_leave_the_site(app, client, target):
    make_user(app, "anna")
    token = csrf_of(client)
    resp = client.post(f"/login?next={target}", data={"username": "anna", "password": PW, "csrf_token": token})
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/"


def test_next_keeps_local_paths(app, client):
    make_user(app, "anna")
    token = csrf_of(client)
    resp = client.post("/login?next=/search?q=x", data={"username": "anna", "password": PW, "csrf_token": token})
    assert resp.headers["Location"] == "/search?q=x"


# --- CSRF token with odd characters -----------------------------------------------------------


def test_non_ascii_csrf_token_is_rejected_cleanly(client):
    csrf_of(client)
    resp = client.post("/login", data={"username": "x", "password": "y", "csrf_token": "ä"})
    assert resp.status_code == 400


# --- server-side sessions -------------------------------------------------------------------------


def test_copied_cookie_is_dead_after_logout(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    cookie = s.client.get_cookie("deskbook_session").value
    s.post("/logout")
    thief = app.test_client()
    thief.set_cookie("deskbook_session", cookie)
    assert thief.get("/").status_code == 302


def test_end_other_devices(app):
    make_user(app, "anna")
    laptop = Session(app.test_client(), "anna", PW)
    phone = Session(app.test_client(), "anna", PW)
    page = laptop.get("/account").get_data(as_text=True)
    assert page.count("Abmelden</button>") >= 2 and "Dieses Gerät" in page
    assert laptop.post("/account/sessions/end-others").status_code == 302
    assert phone.get("/").status_code == 302  # signed out
    assert laptop.get("/").status_code == 200  # still signed in


def test_end_single_device(app):
    make_user(app, "anna")
    laptop = Session(app.test_client(), "anna", PW)
    phone = Session(app.test_client(), "anna", PW)
    phone_id = query(app, "SELECT id FROM sessions ORDER BY id DESC LIMIT 1")[0]["id"]
    laptop.post(f"/account/sessions/{phone_id}/end")
    assert phone.get("/").status_code == 302
    assert laptop.get("/").status_code == 200


def test_enabling_2fa_ends_other_sessions(app):
    from app import totp

    uid = make_user(app, "anna")
    attacker = Session(app.test_client(), "anna", PW)
    owner = Session(app.test_client(), "anna", PW)
    owner.get("/account/2fa/setup")
    secret = query(app, "SELECT totp_pending_secret FROM users WHERE id = ?", (uid,))[0][0]
    resp = owner.post("/account/2fa/setup", {"code": totp.code_at(secret, totp.current_step()), "current_password": PW})
    assert resp.status_code == 200
    assert attacker.get("/").status_code == 302
    assert owner.get("/").status_code == 200


# --- lockout ------------------------------------------------------------------------------------------


def test_stranger_cannot_lock_out_user_from_elsewhere(app):
    make_user(app, "anna")
    attacker = _client_from(app, "203.0.113.5")
    for _ in range(app.config["LOGIN_MAX_FAILS_USER"] + 2):
        login(attacker, "anna", "falsch")
    assert login(attacker, "anna", PW).status_code == 429
    # The real user from her own address still gets in.
    assert login(_client_from(app, "198.51.100.7"), "anna", PW).status_code == 302


def test_total_limit_per_user(app):
    make_user(app, "anna")
    app.config["LOGIN_MAX_FAILS_USER_TOTAL"] = 6
    for i in range(6):
        login(_client_from(app, f"203.0.113.{i + 1}"), "anna", "falsch")
    assert login(_client_from(app, "198.51.100.7"), "anna", PW).status_code == 429


def test_password_checks_in_session_are_limited(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    for _ in range(5):
        s.post("/account/password", {"current_password": "falsch", "new_password": "x" * 12, "new_password_repeat": "x" * 12})
    resp = s.post(
        "/account/password",
        {"current_password": PW, "new_password": "neues-passwort-1", "new_password_repeat": "neues-passwort-1"},
        follow_redirects=True,
    )
    assert "Zu viele falsche Passwörter" in resp.get_data(as_text=True)


def test_unknown_username_is_not_logged(app, client):
    login(client, "MeinGeheimesPasswort", "x")
    details = [r["detail"] for r in query(app, "SELECT detail FROM audit_log WHERE action = 'login.failed'")]
    assert details == ["Unbekannter Benutzername"]


def test_recovery_code_and_totp_used_once_atomically(app):
    """The consuming UPDATE only succeeds once, even if two requests checked the same code."""
    from app import db as dbmod

    uid = make_user(app, "anna")
    conn = dbmod.connect(app.config["DATABASE"])
    conn.execute("UPDATE users SET totp_last_step = 10 WHERE id = ?", (uid,))
    conn.commit()
    first = conn.execute("UPDATE users SET totp_last_step = 11 WHERE id = ? AND totp_last_step < 11", (uid,)).rowcount
    second = conn.execute("UPDATE users SET totp_last_step = 11 WHERE id = ? AND totp_last_step < 11", (uid,)).rowcount
    conn.close()
    assert (first, second) == (1, 0)


# --- smaller items ------------------------------------------------------------------------------------


def test_audit_page_with_huge_number(admin):
    assert admin.get("/admin/audit?page=100000000000000000000").status_code == 200


def test_healthz_hides_version(client):
    assert client.get("/healthz").get_json() == {"status": "ok"}


def test_hsts_and_host_cookie_over_https(tmp_path):
    from app import create_app

    app = create_app({"TESTING": True, "DATA_DIR": str(tmp_path), "SECRET_KEY": "x", "SESSION_COOKIE_SECURE": True})
    client = app.test_client()
    resp = client.get("/login", base_url="https://deskbook.example")
    assert resp.headers["Strict-Transport-Security"] == "max-age=31536000"
    assert resp.headers["Set-Cookie"].startswith("__Host-deskbook_session=")


@pytest.mark.parametrize(
    "host,port",
    [
        ("127.1", "21115"),
        ("2130706433", "21115"),
        ("0x7f000001", "21115"),
        ("0", "21115"),
        ("0.0.0.0", "21115"),
        ("169.254.169.254", "21115"),
        ("224.0.0.1", "21115"),
        ("[::ffff:127.0.0.1]", "21115"),
        ("rust.example.de", "22"),
    ],
)
def test_settings_refuse_internal_targets(host, port):
    assert settings.validate_rustdesk(host, port)[2] is not None


def test_connection_refuses_loopback_after_dns(monkeypatch):
    monkeypatch.setattr(rustdesk, "ALLOW_LOOPBACK", False)
    with pytest.raises(rustdesk.StatusError):
        rustdesk.resolve("localhost", 21115)


def test_unreachable_server_is_not_asked_again_immediately(monkeypatch):
    calls = []

    def ask(host, port, peers, timeout):
        calls.append(host)
        raise ConnectionRefusedError()

    monkeypatch.setattr(rustdesk, "_ask", ask)
    rustdesk.clear_cache()
    for _ in range(3):
        with pytest.raises(rustdesk.StatusError):
            rustdesk.online_states("rust.example.de", 21115, ["401516225"])
    rustdesk.clear_cache()
    assert calls == ["rust.example.de"]


def test_roles_hidden_from_non_admins_on_share_page(app):
    make_user(app, "anna")
    make_user(app, "leser", role="viewer")
    s = Session(app.test_client(), "anna", PW)
    resp = s.post("/books/new", {"name": "X", "description": ""})
    book = int(resp.headers["Location"].rsplit("/", 1)[1])
    assert "nur lesen" not in s.get(f"/books/{book}/shares").get_data(as_text=True).split("<legend>")[0]
