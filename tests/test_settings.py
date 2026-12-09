import pytest

from app import rustdesk, settings
from conftest import Session, make_user, query

PW = "benutzer-passwort-1"


@pytest.fixture(autouse=True)
def _fresh_cache():
    rustdesk.clear_cache()
    yield
    rustdesk.clear_cache()


@pytest.fixture()
def fake_ask(monkeypatch):
    """Replace the network call: IDs starting with 4 are online; host 'down.example' fails."""
    calls = []

    def ask(host, port, peers, timeout):
        calls.append((host, port))
        if host == "down.example":
            raise ConnectionRefusedError()
        return [p.startswith("4") for p in peers]

    monkeypatch.setattr(rustdesk, "_ask", ask)
    return calls


def _book_with_devices(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    resp = s.post("/books/new", {"name": "Büro", "description": ""})
    book = int(resp.headers["Location"].rsplit("/", 1)[1])
    for device in ("401516225", "55295831"):
        s.post(f"/books/{book}/entries/new", {"device_id": device, "name": device, "tags": "", "note": ""})
    return s, book


def test_settings_admin_only(app, admin):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    assert s.get("/admin/settings").status_code == 403
    assert admin.get("/admin/settings").status_code == 200


@pytest.mark.parametrize(
    "host,port,fragment",
    [
        ("localhost", "21115", "Loopback"),
        ("127.0.0.1", "21115", "Loopback"),
        ("[::1]", "21115", "Loopback"),
        ("http://rust.example.de", "21115", "ohne http://"),
        ("rust.example.de:21116", "21115", "ohne Port"),
        ("bad_host!", "21115", "kein gültiger"),
        ("rust.example.de", "99999", "Port muss"),
    ],
)
def test_settings_validation(app, admin, host, port, fragment):
    resp = admin.post("/admin/settings", {"rustdesk_host": host, "rustdesk_port": port, "action": "save"})
    assert resp.status_code == 200 and fragment in resp.get_data(as_text=True)
    assert query(app, "SELECT * FROM settings") == []


def test_settings_test_does_not_save(app, admin, fake_ask):
    ok = admin.post("/admin/settings", {"rustdesk_host": "rust.example.de", "rustdesk_port": "21115", "action": "test"})
    assert "Verbindung erfolgreich" in ok.get_data(as_text=True)
    fail = admin.post("/admin/settings", {"rustdesk_host": "down.example", "rustdesk_port": "21115", "action": "test"})
    assert "Verbindung abgelehnt" in fail.get_data(as_text=True)
    assert query(app, "SELECT * FROM settings") == []


def test_settings_save_used_for_status(app, admin, fake_ask):
    s, book = _book_with_devices(app)
    assert s.get(f"/books/{book}/status").get_json()["available"] is False

    resp = admin.post("/admin/settings", {"rustdesk_host": "rust.example.de", "rustdesk_port": "21115", "action": "save"})
    assert resp.status_code == 302
    data = s.get(f"/books/{book}/status").get_json()
    assert data == {"available": True, "online": {"401516225": True, "55295831": False}}
    assert fake_ask[-1] == ("rust.example.de", 21115)
    assert "data-status-url" in s.get(f"/books/{book}").get_data(as_text=True)
    assert query(app, "SELECT action FROM audit_log WHERE action = 'settings.rustdesk'")


def test_ui_overrides_env_and_reset(app, admin, fake_ask):
    app.config.update(RUSTDESK_HOST="env.example", RUSTDESK_PORT=21115)
    s, book = _book_with_devices(app)
    s.get(f"/books/{book}/status")
    assert fake_ask[-1][0] == "env.example"

    # An empty host saved in the interface switches the feature off despite the environment.
    admin.post("/admin/settings", {"rustdesk_host": "", "rustdesk_port": "21115", "action": "save"})
    assert s.get(f"/books/{book}/status").get_json() == {"available": False, "reason": "disabled"}
    assert "Docker-Vorgabe verwenden" in admin.get("/admin/settings").get_data(as_text=True)

    admin.post("/admin/settings", {"action": "reset"})
    assert query(app, "SELECT * FROM settings") == []
    rustdesk.clear_cache()
    s.get(f"/books/{book}/status")
    assert fake_ask[-1][0] == "env.example"


def test_validate_accepts_hosts():
    assert settings.validate_rustdesk("rust.example.de", "")[2] is None
    assert settings.validate_rustdesk("85.190.96.35", "21115")[2] is None
    assert settings.validate_rustdesk("[2001:db8::1]", "21115")[:2] == ("2001:db8::1", 21115)
    assert settings.validate_rustdesk("host.docker.internal", "21115")[2] is None


def test_share_page_lists_users_first(app):
    make_user(app, "anna")
    make_user(app, "bernd")
    s, book = Session(app.test_client(), "anna", PW), None
    resp = s.post("/books/new", {"name": "X", "description": ""})
    book = int(resp.headers["Location"].rsplit("/", 1)[1])
    page = s.get(f"/books/{book}/shares").get_data(as_text=True)
    assert 'value="user:' in page
    assert page.index('label="Benutzer"') < page.find('label="Gruppen"') or 'label="Gruppen"' not in page
    resp = s.post(f"/books/{book}/shares", {"target": "user:" + str(query(app, "SELECT id FROM users WHERE username='bernd'")[0]["id"]), "permission": "write"})
    assert resp.status_code == 302
    assert "bernd" in s.get(f"/books/{book}/shares").get_data(as_text=True)
