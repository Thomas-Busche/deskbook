import socket
import threading

import pytest

from app import rustdesk
from conftest import Session, make_user

PW = "benutzer-passwort-1"


class FakeHbbs:
    """Answers OnlineRequest like hbbs 1.1.16 (states bitmap, first peer = highest bit)."""

    def __init__(self, online):
        self.online = set(online)
        self.requests = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                message = rustdesk._recv_frame(conn)
                peers = []
                for number, _wire, value in rustdesk._fields(message):
                    assert number == rustdesk.ONLINE_REQUEST
                    for inner_number, _w, inner_value in rustdesk._fields(value):
                        if inner_number == 2:
                            peers.append(inner_value.decode())
                self.requests.append(peers)
                states = bytearray((len(peers) + 7) // 8)
                for i, peer in enumerate(peers):
                    if peer in self.online:
                        states[i // 8] |= 1 << (7 - i % 8)
                answer = rustdesk._field_bytes(rustdesk.ONLINE_RESPONSE, rustdesk._field_bytes(1, bytes(states)))
                conn.sendall(rustdesk._frame(answer))

    def close(self):
        self.sock.close()


@pytest.fixture(autouse=True)
def _fresh_cache(monkeypatch):
    # The fake hbbs listens on 127.0.0.1, which production refuses.
    monkeypatch.setattr(rustdesk, "ALLOW_LOOPBACK", True)
    rustdesk.clear_cache()
    yield
    rustdesk.clear_cache()


def test_codec_roundtrip_large():
    peers = [f"{100000000 + i}" for i in range(300)]
    fake = FakeHbbs(online=peers[::3])
    try:
        states = rustdesk.online_states("127.0.0.1", fake.port, peers)
    finally:
        fake.close()
    assert [p for p in peers if states[p]] == peers[::3]
    assert [len(r) for r in fake.requests] == [200, 100]  # chunked


def test_frame_header_sizes():
    for size in (10, 63, 64, 0x3FFF, 0x4000):
        frame = rustdesk._frame(b"x" * size)
        head_len = (frame[0] & 3) + 1
        assert int.from_bytes(frame[:head_len], "little") >> 2 == size


def _setup_book(app):
    make_user(app, "anna")
    s = Session(app.test_client(), "anna", PW)
    resp = s.post("/books/new", {"name": "Büro", "description": ""})
    book = int(resp.headers["Location"].rsplit("/", 1)[1])
    for device in ("401516225", "55295831"):
        s.post(f"/books/{book}/entries/new", {"device_id": device, "name": device, "tags": "", "note": ""})
    return s, book


def test_status_disabled_by_default(app):
    s, book = _setup_book(app)
    assert s.get(f"/books/{book}/status").get_json() == {"available": False, "reason": "disabled"}
    assert "data-status-url" not in s.get(f"/books/{book}").get_data(as_text=True)


def test_status_from_hbbs(app):
    fake = FakeHbbs(online={"401516225"})
    app.config.update(RUSTDESK_HOST="127.0.0.1", RUSTDESK_PORT=fake.port)
    try:
        s, book = _setup_book(app)
        assert "data-status-url" in s.get(f"/books/{book}").get_data(as_text=True)
        data = s.get(f"/books/{book}/status").get_json()
    finally:
        fake.close()
    assert data == {"available": True, "online": {"401516225": True, "55295831": False}}

    make_user(app, "bernd")
    other = Session(app.test_client(), "bernd", PW)
    assert other.get(f"/books/{book}/status").status_code == 404


def test_status_unreachable(app):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listens there now
    app.config.update(RUSTDESK_HOST="127.0.0.1", RUSTDESK_PORT=port)
    s, book = _setup_book(app)
    assert s.get(f"/books/{book}/status").get_json() == {"available": False, "reason": "unreachable"}
