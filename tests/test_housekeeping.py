import io
import json
import time

from conftest import Session, make_user, query
from app import housekeeping
from app.db import connect

PW = "benutzer-passwort-1"


def _exec(app, sql, params=()):
    conn = connect(app.config["DATABASE"])
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def _old_audit(app, days, action="test.old"):
    _exec(app, "INSERT INTO audit_log (ts, action) VALUES (datetime('now', ?), ?)", (f"-{days} days", action))


# --- activity log retention -----------------------------------------------------------------


def test_old_audit_entries_are_deleted(app):
    _old_audit(app, 100, "test.old")
    _old_audit(app, 10, "test.recent")
    with app.test_request_context():
        assert housekeeping.run() == 1
    actions = {r["action"] for r in query(app, "SELECT action FROM audit_log")}
    assert "test.old" not in actions and "test.recent" in actions


def test_retention_zero_keeps_everything(app, admin):
    _old_audit(app, 4000, "test.ancient")
    admin.post("/admin/settings", {"action": "retention", "retention_days": "0"})
    with app.test_request_context():
        housekeeping.run()
    assert query(app, "SELECT 1 FROM audit_log WHERE action = 'test.ancient'")


def test_retention_setting_saves_and_cleans_up(app, admin):
    _old_audit(app, 40, "test.forty")
    resp = admin.post("/admin/settings", {"action": "retention", "retention_days": "30"}, follow_redirects=True)
    page = resp.get_data(as_text=True)
    assert "1 ältere Protokolleinträge wurden gelöscht" in page
    assert "nach 30 Tagen gelöscht" in page
    assert not query(app, "SELECT 1 FROM audit_log WHERE action = 'test.forty'")
    assert query(app, "SELECT value FROM settings WHERE key = 'audit_retention_days'")[0]["value"] == "30"
    assert query(app, "SELECT 1 FROM audit_log WHERE action = 'settings.retention'")
    assert "nach 30 Tagen automatisch gelöscht" in admin.get("/admin/audit").get_data(as_text=True)


def test_retention_rejects_bad_values(app, admin):
    for bad in ("-1", "abc", "99999", ""):
        resp = admin.post("/admin/settings", {"action": "retention", "retention_days": bad}, follow_redirects=True)
        assert "Bitte eine Zahl von 0 bis" in resp.get_data(as_text=True)
    assert not query(app, "SELECT 1 FROM settings WHERE key = 'audit_retention_days'")


def test_retention_setting_is_admin_only(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    assert s.post("/admin/settings", {"action": "retention", "retention_days": "1"}).status_code == 403


def test_expired_sessions_and_attempts_are_deleted(app, admin):
    uid = query(app, "SELECT id FROM users WHERE username = 'admin'")[0]["id"]
    now = time.time()
    _exec(
        app,
        "INSERT INTO sessions (token_hash, user_id, sv, remember, created_at, last_seen) VALUES (?, ?, 1, 0, ?, ?)",
        ("alt-ohne-merken", uid, now - 13 * 3600, now - 13 * 3600),
    )
    _exec(
        app,
        "INSERT INTO sessions (token_hash, user_id, sv, remember, created_at, last_seen) VALUES (?, ?, 1, 1, ?, ?)",
        ("gemerkt", uid, now - 13 * 3600, now - 13 * 3600),
    )
    _exec(app, "INSERT INTO login_attempts (key, ts) VALUES ('ip:192.0.2.1', ?)", (now - 2 * 86400,))
    with app.test_request_context():
        housekeeping.run()
    hashes = {r["token_hash"] for r in query(app, "SELECT token_hash FROM sessions")}
    assert "alt-ohne-merken" not in hashes and "gemerkt" in hashes
    assert not query(app, "SELECT 1 FROM login_attempts WHERE key = 'ip:192.0.2.1'")
    # The admin's own current session survives.
    assert admin.get("/account").status_code == 200


def test_cleanup_runs_on_requests_once_per_interval(app, monkeypatch):
    calls = []
    monkeypatch.setattr(housekeeping, "_last_run", 0.0)
    monkeypatch.setattr(housekeeping, "run", lambda: calls.append(1))
    client = app.test_client()
    client.get("/login")
    client.get("/login")
    assert calls == [1]


# --- import ---------------------------------------------------------------------------------


def _book(s):
    resp = s.post("/books/new", {"name": "Kunden"})
    return int(resp.headers["Location"].rsplit("/", 1)[1])


def _import(s, book, content, filename, overwrite=False):
    data = {"file": (io.BytesIO(content.encode("utf-8")), filename)}
    if overwrite:
        data["overwrite"] = "1"
    return s.post(f"/books/{book}/import", data, content_type="multipart/form-data", follow_redirects=True)


def test_overwrite_only_changes_columns_in_file(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = _book(s)
    _import(s, book, "device_id;name;tags;note\n401516225;Büro;Windows;Empfang\n", "a.csv")
    _import(s, book, "device_id;name\n401516225;Büro neu\n", "b.csv", overwrite=True)
    row = query(app, "SELECT * FROM entries WHERE book_id = ?", (book,))[0]
    assert (row["name"], row["tags"], row["note"]) == ("Büro neu", "Windows", "Empfang")
    # A file with IDs only changes nothing, it only counts as skipped.
    page = _import(s, book, "id\n401516225\n", "c.csv", overwrite=True).get_data(as_text=True)
    assert "0 aktualisiert, 1 übersprungen" in page
    assert query(app, "SELECT name FROM entries WHERE book_id = ?", (book,))[0]["name"] == "Büro neu"


def test_json_export_can_be_imported_again(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    src = _book(s)
    _import(s, src, "device_id;name;tags;note\n401516225;Büro;Windows, Büro;Empfang\n55295831;Laptop;;\n", "a.csv")
    exported = s.get(f"/books/{src}/export.json").get_data(as_text=True)
    dst = _book(s)
    page = _import(s, dst, exported, "sicherung.json").get_data(as_text=True)
    assert "2 neu" in page
    rows = query(app, "SELECT device_id, name, tags, note FROM entries WHERE book_id = ? ORDER BY device_id", (dst,))
    assert [tuple(r) for r in rows] == [("401516225", "Büro", "Windows, Büro", "Empfang"), ("55295831", "Laptop", "", "")]


def test_json_list_with_tag_list(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = _book(s)
    payload = json.dumps([{"id": 401516225, "alias": "PC", "tags": ["A", "B"]}, {"name": "ohne ID"}])
    page = _import(s, book, payload, "liste.json").get_data(as_text=True)
    assert "1 neu, 0 aktualisiert, 0 übersprungen, 1 ungültig" in page
    assert query(app, "SELECT tags FROM entries WHERE book_id = ?", (book,))[0]["tags"] == "A, B"


def test_broken_json_is_reported(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    book = _book(s)
    assert "fehlerhaft" in _import(s, book, "{kaputt", "x.json").get_data(as_text=True)
    assert "keine Liste" in _import(s, book, '{"entries": 5}', "x.json").get_data(as_text=True)
    assert "keine Liste" in _import(s, book, '[1, 2]', "x.json").get_data(as_text=True)
