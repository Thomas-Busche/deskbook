import io
import json
import re

from conftest import ADMIN_PASSWORD, Session, csrf_of, login, make_user, query

PW = "benutzer-passwort-1"


def new_book(session, name="Büro"):
    resp = session.post("/books/new", {"name": name, "description": ""})
    assert resp.status_code == 302, resp.get_data(as_text=True)
    return int(re.search(r"/books/(\d+)", resp.headers["Location"]).group(1))


def add_entry(session, book_id, device_id="401 516 225", name="PC 1", tags="", note=""):
    return session.post(
        f"/books/{book_id}/entries/new",
        {"device_id": device_id, "name": name, "tags": tags, "note": note},
    )


# --- authentication ----------------------------------------------------------------------


def test_healthz_and_login_required(client):
    assert client.get("/healthz").get_json()["status"] == "ok"
    resp = client.get("/")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_security_headers(client):
    resp = client.get("/login")
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_login_wrong_and_right(client):
    assert login(client, "admin", "falsch").status_code == 401
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 302
    assert client.get("/").status_code == 200


def test_post_without_csrf_is_rejected(client):
    resp = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert resp.status_code == 400


def test_lockout_after_failed_logins(app, client):
    make_user(app, "anna")
    for _ in range(app.config["LOGIN_MAX_FAILS_USER"]):
        login(client, "anna", "falsch")
    # Even the right password is refused while locked.
    assert login(client, "anna", PW).status_code == 429


def test_admin_reset_lifts_lockout(app, admin):
    uid = make_user(app, "anna")
    other = app.test_client()
    for _ in range(app.config["LOGIN_MAX_FAILS_USER"]):
        login(other, "anna", "falsch")
    admin.post(f"/admin/users/{uid}/password", {"password": "neues-passwort-99"})
    assert login(app.test_client(), "anna", "neues-passwort-99").status_code == 302


def test_must_change_password_is_enforced(app):
    make_user(app, "neu", must_change=1)
    s = Session(app.test_client(), "neu", PW)
    resp = s.get("/")
    assert resp.status_code == 302 and "/account" in resp.headers["Location"]
    resp = s.post(
        "/account/password",
        {"current_password": PW, "new_password": "ganz-neues-pw-1", "new_password_repeat": "ganz-neues-pw-1"},
    )
    assert resp.status_code == 302
    assert s.get("/").status_code == 200


def test_password_change_ends_other_sessions(app):
    make_user(app, "anna")
    first = Session(app.test_client(), "anna", PW)
    second = Session(app.test_client(), "anna", PW)
    first.post(
        "/account/password",
        {"current_password": PW, "new_password": "anderes-pw-123", "new_password_repeat": "anderes-pw-123"},
    )
    assert first.get("/").status_code == 200
    assert second.get("/").status_code == 302  # logged out


def test_short_password_rejected(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    s.post("/account/password", {"current_password": PW, "new_password": "kurz", "new_password_repeat": "kurz"})
    assert login(app.test_client(), "anna", PW).status_code == 302  # unchanged


def test_open_redirect_blocked(app, client):
    token = csrf_of(client)
    resp = client.post(
        "/login?next=//evil.example/x",
        data={"username": "admin", "password": ADMIN_PASSWORD, "csrf_token": token},
    )
    assert resp.headers["Location"] == "/"


# --- books and entries -------------------------------------------------------------------


def test_editor_creates_book_and_entries(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = new_book(s)
    assert add_entry(s, book, "401 516 225", "Büro-PC", tags="Büro, Windows, büro").status_code == 302
    row = query(app, "SELECT * FROM entries WHERE book_id = ?", (book,))[0]
    assert row["device_id"] == "401516225"
    assert row["tags"] == "Büro, Windows"
    page = s.get(f"/books/{book}").get_data(as_text=True)
    assert "rustdesk://connection/new/401516225" in page
    assert "rustdesk://file-transfer/401516225" in page
    assert "401 516 225" in page


def test_invalid_and_duplicate_ids(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = new_book(s)
    assert add_entry(s, book, "<script>", "x").status_code == 200
    assert add_entry(s, book, "123456789", "A").status_code == 302
    assert add_entry(s, book, "123 456 789", "B").status_code == 200  # duplicate
    assert len(query(app, "SELECT * FROM entries WHERE book_id = ?", (book,))) == 1


def test_html_is_escaped(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = new_book(s, "<b>fett</b>")
    add_entry(s, book, "111222333", "<img src=x onerror=alert(1)>")
    page = s.get(f"/books/{book}").get_data(as_text=True)
    assert "<img src=x" not in page and "&lt;img" in page
    assert "<b>fett</b>" not in page


def test_viewer_cannot_create_books(app):
    make_user(app, "leser", role="viewer")
    s = Session(app.test_client(), "leser", PW)
    assert s.post("/books/new", {"name": "x"}).status_code == 403


def test_private_book_is_invisible_to_others(app):
    make_user(app, "anna")
    make_user(app, "bernd")
    anna = Session(app.test_client(), "anna", PW)
    bernd = Session(app.test_client(), "bernd", PW)
    book = new_book(anna)
    add_entry(anna, book, "999888777", "Geheim")
    assert bernd.get(f"/books/{book}").status_code == 404
    assert "Keine Treffer" in bernd.get("/search?q=Geheim").get_data(as_text=True)
    assert "999 888 777" not in bernd.get("/search?q=999888777").get_data(as_text=True)
    assert bernd.get(f"/books/{book}/export.csv").status_code == 404


def test_share_read_then_write(app):
    make_user(app, "anna")
    bernd_id = make_user(app, "bernd")
    anna = Session(app.test_client(), "anna", PW)
    bernd = Session(app.test_client(), "bernd", PW)
    book = new_book(anna)

    anna.post(f"/books/{book}/shares", {"target": f"user:{bernd_id}", "permission": "read"})
    assert bernd.get(f"/books/{book}").status_code == 200
    assert add_entry(bernd, book).status_code == 403
    assert bernd.get(f"/books/{book}/shares").status_code == 403
    assert bernd.get(f"/books/{book}/delete").status_code == 403

    anna.post(f"/books/{book}/shares", {"target": f"user:{bernd_id}", "permission": "write"})
    assert len(query(app, "SELECT * FROM book_shares WHERE book_id = ?", (book,))) == 1  # updated, not doubled
    assert add_entry(bernd, book).status_code == 302
    assert bernd.get(f"/books/{book}/shares").status_code == 403  # still not owner


def test_share_with_group(app, admin):
    make_user(app, "anna")
    bernd_id = make_user(app, "bernd")
    admin.post("/admin/groups/new", {"name": "Team", "description": "", "members": [str(bernd_id)]})
    group_id = query(app, "SELECT id FROM groups WHERE name = 'Team'")[0]["id"]
    anna = Session(app.test_client(), "anna", PW)
    bernd = Session(app.test_client(), "bernd", PW)
    book = new_book(anna)
    anna.post(f"/books/{book}/shares", {"target": f"group:{group_id}", "permission": "write"})
    assert add_entry(bernd, book).status_code == 302
    # Leaving the group removes access.
    admin.post(f"/admin/groups/{group_id}/edit", {"name": "Team", "description": ""})
    assert bernd.get(f"/books/{book}").status_code == 404


def test_viewer_role_never_writes(app):
    make_user(app, "anna")
    leser_id = make_user(app, "leser", role="viewer")
    anna = Session(app.test_client(), "anna", PW)
    leser = Session(app.test_client(), "leser", PW)
    book = new_book(anna)
    anna.post(f"/books/{book}/shares", {"target": f"user:{leser_id}", "permission": "write"})
    assert leser.get(f"/books/{book}").status_code == 200
    assert add_entry(leser, book).status_code == 403


def test_delete_book_needs_name(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = new_book(s, "Kunden")
    s.post(f"/books/{book}/delete", {"confirm_name": "falsch"})
    assert query(app, "SELECT COUNT(*) AS n FROM books")[0]["n"] == 1
    s.post(f"/books/{book}/delete", {"confirm_name": "Kunden"})
    assert query(app, "SELECT COUNT(*) AS n FROM books")[0]["n"] == 0


def test_copy_and_move_entry(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    a = new_book(s, "A")
    b = new_book(s, "B")
    add_entry(s, a, "123123123", "PC")
    entry = query(app, "SELECT id FROM entries WHERE book_id = ?", (a,))[0]["id"]
    s.post(f"/books/{a}/entries/{entry}/copy", {"target_book": str(b), "mode": "copy"})
    assert len(query(app, "SELECT * FROM entries")) == 2
    # Moving into a book that already has the ID is refused.
    s.post(f"/books/{a}/entries/{entry}/copy", {"target_book": str(b), "mode": "move"})
    assert len(query(app, "SELECT * FROM entries WHERE book_id = ?", (a,))) == 1


def test_cannot_copy_into_foreign_book(app):
    make_user(app, "anna")
    make_user(app, "bernd")
    anna = Session(app.test_client(), "anna", PW)
    bernd = Session(app.test_client(), "bernd", PW)
    a = new_book(anna)
    add_entry(anna, a, "123123123", "PC")
    foreign = new_book(bernd, "Fremd")
    entry = query(app, "SELECT id FROM entries")[0]["id"]
    assert anna.post(f"/books/{a}/entries/{entry}/copy", {"target_book": str(foreign), "mode": "copy"}).status_code == 404


def test_transfer_ownership(app):
    make_user(app, "anna")
    bernd_id = make_user(app, "bernd")
    anna = Session(app.test_client(), "anna", PW)
    book = new_book(anna)
    anna.post(f"/books/{book}/transfer", {"new_owner": str(bernd_id)})
    assert query(app, "SELECT owner_id FROM books WHERE id = ?", (book,))[0]["owner_id"] == bernd_id
    assert anna.get(f"/books/{book}/shares").status_code == 403
    assert add_entry(anna, book).status_code == 302  # kept write access


# --- import / export ---------------------------------------------------------------------


def test_import_and_export(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = new_book(s)
    csv_data = "id;Name;Tags;Notiz\n401 516 225;Büro;Büro;\n55295831;=HYPERLINK(1);;Formel\nkaputt!;x;;\n"
    resp = s.post(
        f"/books/{book}/import",
        {"file": (io.BytesIO(csv_data.encode("utf-8")), "liste.csv")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 302
    rows = query(app, "SELECT * FROM entries WHERE book_id = ? ORDER BY device_id", (book,))
    assert [r["device_id"] for r in rows] == ["401516225", "55295831"]

    exported = s.get(f"/books/{book}/export.csv").get_data(as_text=True)
    assert "'=HYPERLINK(1)" in exported  # formula neutralised
    data = json.loads(s.get(f"/books/{book}/export.json").get_data(as_text=True))
    assert len(data["entries"]) == 2

    # Re-import without overwrite skips, with overwrite updates.
    s.post(
        f"/books/{book}/import",
        {"file": (io.BytesIO(b"device_id,name\n401516225,Neu\n"), "x.csv"), "overwrite": "1"},
        content_type="multipart/form-data",
    )
    assert query(app, "SELECT name FROM entries WHERE device_id = '401516225'")[0]["name"] == "Neu"


# --- administration ----------------------------------------------------------------------


def test_admin_pages_forbidden_for_users(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    for path in ("/admin/users", "/admin/groups", "/admin/audit", "/admin/users/new"):
        assert s.get(path).status_code == 403


def test_admin_creates_user_with_generated_password(app, admin):
    resp = admin.post("/admin/users/new", {"username": "carla", "display_name": "Carla", "role": "viewer"})
    assert resp.status_code == 200
    password = re.search(r'data-copy="([^"]+)"', resp.get_data(as_text=True)).group(1)
    s = Session(app.test_client(), "carla", password)
    assert "/account" in s.get("/").headers["Location"]  # must change first


def test_last_admin_is_protected(app, admin):
    admin_id = query(app, "SELECT id FROM users WHERE username = 'admin'")[0]["id"]
    admin.post(f"/admin/users/{admin_id}/edit", {"display_name": "", "role": "editor", "active": "1"})
    assert query(app, "SELECT role FROM users WHERE id = ?", (admin_id,))[0]["role"] == "admin"


def test_deactivated_user_is_logged_out(app, admin):
    uid = make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    admin.post(f"/admin/users/{uid}/edit", {"display_name": "", "role": "editor"})  # active unchecked
    assert s.get("/").status_code == 302
    assert login(app.test_client(), "anna", PW).status_code == 401


def test_delete_user_transfers_books(app, admin):
    uid = make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = new_book(s)
    admin.post(f"/admin/users/{uid}/delete", {"confirm_name": "anna"})
    admin_id = query(app, "SELECT id FROM users WHERE username = 'admin'")[0]["id"]
    assert query(app, "SELECT owner_id FROM books WHERE id = ?", (book,))[0]["owner_id"] == admin_id
    assert not query(app, "SELECT * FROM users WHERE username = 'anna'")


def test_admin_sees_all_books_and_audit(app, admin):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = new_book(s, "Annas Buch")
    assert admin.get(f"/books/{book}").status_code == 200
    assert "Annas Buch" in admin.get("/").get_data(as_text=True)
    log = admin.get("/admin/audit").get_data(as_text=True)
    assert "book.create" in log


# --- two-factor login and "remember me" ----------------------------------------------------

from app import totp  # noqa: E402


def test_totp_matches_rfc6238_vectors():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # base32 of "12345678901234567890"
    assert totp.code_at(secret, 59 // 30) == "287082"
    assert totp.code_at(secret, 1111111109 // 30) == "081804"
    assert totp.code_at(secret, 2000000000 // 30) == "279037"


def test_totp_refuses_reuse():
    secret = totp.new_secret()
    step = totp.current_step()
    code = totp.code_at(secret, step)
    assert totp.verify(secret, code) == step
    assert totp.verify(secret, code, last_step=step) is None
    assert totp.verify(secret, "123") is None


def _enable_2fa(app, session):
    session.get("/account/2fa/setup")
    uid = query(app, "SELECT id FROM users WHERE username = 'anna'")[0]["id"]
    secret = query(app, "SELECT totp_pending_secret FROM users WHERE id = ?", (uid,))[0][0]
    step = totp.current_step()
    resp = session.post("/account/2fa/setup", {"code": totp.code_at(secret, step), "current_password": PW})
    assert resp.status_code == 200
    codes = re.findall(r"<li>([a-z0-9]{5}-[a-z0-9]{5})</li>", resp.get_data(as_text=True))
    assert len(codes) == 10
    return secret, step, codes


def _password_step(client, password=PW):
    token = csrf_of(client)
    return client.post("/login", data={"username": "anna", "password": password, "csrf_token": token})


def _second_step(client, code):
    html = client.get("/login/2fa").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    return client.post("/login/2fa", data={"code": code, "csrf_token": token})


def test_2fa_login_flow(app):
    make_user(app, "anna")
    secret, step, codes = _enable_2fa(app, Session(app.test_client(), "anna", PW))

    client = app.test_client()
    resp = _password_step(client)
    assert "/login/2fa" in resp.headers["Location"]
    assert client.get("/").status_code == 302  # not logged in yet
    assert _second_step(client, "000000").status_code == 401
    assert _second_step(client, totp.code_at(secret, step + 1)).status_code == 302
    assert client.get("/").status_code == 200

    # A recovery code works exactly once.
    other = app.test_client()
    _password_step(other)
    assert _second_step(other, codes[0].upper()).status_code == 302
    third = app.test_client()
    _password_step(third)
    assert _second_step(third, codes[0]).status_code == 401


def test_2fa_requires_correct_password_first(app):
    make_user(app, "anna")
    _enable_2fa(app, Session(app.test_client(), "anna", PW))
    client = app.test_client()
    assert _password_step(client, "falsch").status_code == 401
    assert "/login" in client.get("/login/2fa").headers["Location"]


def test_admin_resets_2fa(app, admin):
    uid = make_user(app, "anna")
    _enable_2fa(app, Session(app.test_client(), "anna", PW))
    admin.post(f"/admin/users/{uid}/2fa-reset")
    assert query(app, "SELECT totp_secret FROM users WHERE id = ?", (uid,))[0][0] is None
    assert login(app.test_client(), "anna", PW).headers["Location"] == "/"


def test_remember_me_sets_lasting_cookie(app):
    make_user(app, "anna")
    client = app.test_client()
    token = csrf_of(client)
    resp = client.post("/login", data={"username": "anna", "password": PW, "csrf_token": token, "remember": "1"})
    assert "Expires=" in resp.headers["Set-Cookie"]

    client = app.test_client()
    resp = login(client, "anna", PW)
    assert "Expires=" not in resp.headers["Set-Cookie"]


def test_session_expires(app):
    make_user(app, "anna")
    client = app.test_client()
    login(client, "anna", PW)
    with client.session_transaction() as sess:
        sess["login_at"] -= app.config["SESSION_HOURS"] * 3600 + 1
    assert client.get("/").status_code == 302


# --- import/export page and branding -------------------------------------------------------


def test_import_export_page(app):
    make_user(app, "anna")
    make_user(app, "bernd", role="viewer")
    s = Session(app.test_client(), "anna", PW)
    book = new_book(s)
    page = s.get(f"/books/{book}/transfer").get_data(as_text=True)
    assert f"/books/{book}/export.csv" in page and f"/books/{book}/import" in page
    assert f"/books/{book}/transfer" in s.get(f"/books/{book}").get_data(as_text=True)
    # An import without a file goes back to the import/export page.
    resp = s.post(f"/books/{book}/import", {}, content_type="multipart/form-data")
    assert resp.status_code == 302 and resp.headers["Location"].endswith(f"/books/{book}/transfer")
    # Someone without access gets a 404, as for the book itself.
    other = Session(app.test_client(), "bernd", PW)
    assert other.get(f"/books/{book}/transfer").status_code == 404


def test_branding_off_by_default(client):
    assert client.get("/brand/logo").status_code == 404
    assert "brandblock-link" not in client.get("/login").get_data(as_text=True)


def test_branding_logo_and_link(tmp_path):
    from app import create_app

    (tmp_path / "logo.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>', encoding="utf-8")
    app = create_app(
        {
            "TESTING": True,
            "DATA_DIR": str(tmp_path),
            "SECRET_KEY": "x",
            "BRAND_URL": "https://www.example.org/",
        }
    )
    client = app.test_client()
    resp = client.get("/brand/logo")
    assert resp.status_code == 200 and resp.mimetype == "image/svg+xml"
    html = client.get("/login").get_data(as_text=True)
    assert 'href="https://www.example.org/"' in html and ">example.org<" in html.replace("\n", "")


def test_branding_rejects_unsafe_link(tmp_path):
    from app import create_app

    app = create_app({"TESTING": True, "DATA_DIR": str(tmp_path), "SECRET_KEY": "x", "BRAND_URL": "javascript:alert(1)"})
    assert "javascript:" not in app.test_client().get("/login").get_data(as_text=True)


# --- installable web app ------------------------------------------------------------------


def test_manifest_and_service_worker_are_public(app):
    client = app.test_client()
    resp = client.get("/manifest.webmanifest")
    assert resp.status_code == 200 and resp.mimetype == "application/manifest+json"
    data = resp.get_json()
    assert data["display"] == "standalone" and data["start_url"] == "/"
    sizes = {(i["sizes"], i["purpose"]) for i in data["icons"]}
    assert {("192x192", "any"), ("512x512", "any"), ("512x512", "maskable")} <= sizes
    for i in data["icons"]:
        icon = client.get(i["src"])
        assert icon.status_code == 200 and icon.mimetype == "image/png"
    sw = client.get("/sw.js")
    assert sw.status_code == 200 and "javascript" in sw.mimetype
    assert client.get("/static/offline.html").status_code == 200
    assert client.get("/static/apple-touch-icon.png").status_code == 200
    page = client.get("/login").get_data(as_text=True)
    assert 'rel="manifest" href="/manifest.webmanifest"' in page and 'rel="apple-touch-icon"' in page


def test_manifest_reachable_during_forced_password_change(app):
    make_user(app, "neu", must_change=1)
    s = Session(app.test_client(), "neu", PW)
    assert s.get("/manifest.webmanifest").status_code == 200
    assert s.get("/sw.js").status_code == 200
