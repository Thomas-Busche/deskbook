"""Online status of RustDesk peers, asked from the ID server (hbbs).

hbbs answers an ``OnlineRequest`` on its NAT-test port (main port - 1, usually 21115)
without a key or login: it is what the RustDesk client itself uses for the green dots.
A peer counts as online if it registered with hbbs within the last 30 seconds.

Wire format (hbb_common): a frame header from ``BytesCodec`` followed by a protobuf
``RendezvousMessage`` with ``online_request`` (field 23) / ``online_response`` (field 24).

Do not point this at hbbs over the loopback interface: hbbs treats loopback connections
on that port as its text admin console, not as protobuf, and answers nothing useful.
"""

import ipaddress
import logging
import socket
import threading
import time

log = logging.getLogger("deskbook.rustdesk")

ONLINE_REQUEST = 23
ONLINE_RESPONSE = 24
CHUNK = 200
CACHE_SECONDS = 10
# After a failure, do not ask an unreachable server again for this long (keeps workers free).
DOWN_SECONDS = 30
DEFAULT_TIMEOUT = 2.0
# Tests run a fake hbbs on 127.0.0.1; in production loopback and similar targets are refused.
ALLOW_LOOPBACK = False

_cache = {}
_down = {}
_cache_lock = threading.Lock()


class StatusError(Exception):
    pass


# --- minimal protobuf -------------------------------------------------------------------------


def _varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _field_bytes(number, payload):
    return _varint(number << 3 | 2) + _varint(len(payload)) + payload


def _read_varint(data, pos):
    shift = result = 0
    while True:
        if pos >= len(data):
            raise StatusError("truncated varint")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise StatusError("varint too long")


def _fields(data):
    """Yield (number, wire_type, value) for each field of a protobuf message."""
    pos = 0
    while pos < len(data):
        key, pos = _read_varint(data, pos)
        number, wire = key >> 3, key & 7
        if wire == 0:
            value, pos = _read_varint(data, pos)
        elif wire == 2:
            length, pos = _read_varint(data, pos)
            value = data[pos : pos + length]
            if len(value) != length:
                raise StatusError("truncated field")
            pos += length
        elif wire == 1:
            value, pos = data[pos : pos + 8], pos + 8
        elif wire == 5:
            value, pos = data[pos : pos + 4], pos + 4
        else:
            raise StatusError(f"unsupported wire type {wire}")
        yield number, wire, value


# --- hbb_common BytesCodec framing --------------------------------------------------------------


def _frame(payload):
    n = len(payload)
    if n <= 0x3F:
        header = bytes([n << 2])
    elif n <= 0x3FFF:
        header = ((n << 2) | 1).to_bytes(2, "little")
    elif n <= 0x3FFFFF:
        header = ((n << 2) | 2).to_bytes(3, "little")
    else:
        header = ((n << 2) | 3).to_bytes(4, "little")
    return header + payload


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise StatusError("connection closed by hbbs")
        buf += chunk
    return bytes(buf)


def _recv_frame(sock):
    first = _recv_exact(sock, 1)
    head_len = (first[0] & 3) + 1
    header = first + _recv_exact(sock, head_len - 1)
    length = int.from_bytes(header, "little") >> 2
    if length > 1024 * 1024:
        raise StatusError("frame too large")
    return _recv_exact(sock, length)


# --- the query ----------------------------------------------------------------------------------


def encode_request(peers, requester="deskbook"):
    inner = _field_bytes(1, requester.encode()) + b"".join(_field_bytes(2, p.encode()) for p in peers)
    return _frame(_field_bytes(ONLINE_REQUEST, inner))


def decode_response(message, count):
    for number, wire, value in _fields(message):
        if number == ONLINE_RESPONSE and wire == 2:
            states = b""
            for inner_number, inner_wire, inner_value in _fields(value):
                if inner_number == 1 and inner_wire == 2:
                    states = inner_value
            return [bool(i // 8 < len(states) and states[i // 8] >> (7 - i % 8) & 1) for i in range(count)]
    raise StatusError("no online_response in answer")


def _forbidden(ip):
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback and ALLOW_LOOPBACK:
        return False
    return ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast or ip.is_reserved


def resolve(host, port):
    """Resolve host and refuse loopback, link-local (cloud metadata), multicast and similar targets.

    The connection then goes to the checked address, so a DNS answer cannot change in between.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise StatusError("Servername nicht gefunden") from exc
    for family, _type, _proto, _name, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
        if _forbidden(ip):
            raise StatusError("Diese Adresse ist nicht erlaubt (Loopback, Link-local oder reserviert).")
    family, _type, _proto, _name, sockaddr = infos[0]
    return family, sockaddr


def _ask(host, port, peers, timeout):
    family, sockaddr = resolve(host, port)
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        sock.settimeout(timeout)
        sock.sendall(encode_request(peers))
        return decode_response(_recv_frame(sock), len(peers))


def online_states(host, port, device_ids, timeout=DEFAULT_TIMEOUT):
    """Return {device_id: bool} for the given IDs. Raises StatusError if hbbs cannot be asked."""
    ids = sorted(set(device_ids))
    now = time.monotonic()
    result, missing = {}, []
    with _cache_lock:
        if _down.get((host, port), 0) > now:
            raise StatusError("Server war eben nicht erreichbar")
        for device_id in ids:
            hit = _cache.get(device_id)
            if hit and now - hit[1] < CACHE_SECONDS:
                result[device_id] = hit[0]
            else:
                missing.append(device_id)
    for start in range(0, len(missing), CHUNK):
        chunk = missing[start : start + CHUNK]
        try:
            states = _ask(host, port, chunk, timeout)
        except (OSError, StatusError) as exc:
            log.warning("Online-Status von %s:%s nicht abrufbar: %s", host, port, exc)
            with _cache_lock:
                _down[(host, port)] = time.monotonic() + DOWN_SECONDS
            raise StatusError(str(exc)) from exc
        stamp = time.monotonic()
        with _cache_lock:
            for device_id, online in zip(chunk, states):
                _cache[device_id] = (online, stamp)
                result[device_id] = online
    return result


def ping(host, port, timeout=DEFAULT_TIMEOUT):
    """Ask hbbs once, bypassing the cache. Returns the round trip in ms or raises StatusError."""
    start = time.monotonic()
    try:
        _ask(host, port, ["deskbook-test"], timeout)
    except OSError as exc:
        raise StatusError(_describe(exc)) from exc
    return round((time.monotonic() - start) * 1000)


def _describe(exc):
    if isinstance(exc, socket.gaierror):
        return "Servername nicht gefunden"
    if isinstance(exc, ConnectionRefusedError):
        return "Verbindung abgelehnt – läuft hbbs, ist der Port richtig?"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "Zeitüberschreitung – Port gesperrt oder Server nicht erreichbar"
    return str(exc) or exc.__class__.__name__


def clear_cache():
    with _cache_lock:
        _cache.clear()
        _down.clear()
