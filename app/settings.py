"""Settings an administrator can change in the web interface.

A value stored here overrides the environment variable of the same setting. Deleting it
falls back to the environment again.
"""

import ipaddress
import re

from flask import current_app, g

from .db import get_db

HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
RUSTDESK_KEYS = ("rustdesk_host", "rustdesk_port")
DEFAULT_RUSTDESK_PORT = 21115


def all_settings():
    if "settings" not in g:
        g.settings = {row["key"]: row["value"] for row in get_db().execute("SELECT key, value FROM settings")}
    return g.settings


def save(values, user_id):
    db = get_db()
    for key, value in values.items():
        db.execute(
            "INSERT INTO settings (key, value, updated_by) VALUES (?, ?, ?) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = datetime('now'), "
            "updated_by = excluded.updated_by",
            (key, value, user_id),
        )
    g.pop("settings", None)


def delete(keys):
    get_db().executemany("DELETE FROM settings WHERE key = ?", [(k,) for k in keys])
    g.pop("settings", None)


def rustdesk_target():
    """(host, port, source) for the online status. host is None when the feature is off.

    source is "ui" (set in the web interface), "env" (environment variable) or None.
    """
    stored = all_settings()
    if "rustdesk_host" in stored:
        host = stored["rustdesk_host"] or None
        port = int(stored.get("rustdesk_port") or DEFAULT_RUSTDESK_PORT)
        return host, port, "ui"
    host = current_app.config["RUSTDESK_HOST"]
    return host, current_app.config["RUSTDESK_PORT"], ("env" if host else None)


def validate_rustdesk(host, port):
    """Return (host, port, error). An empty host is valid and switches the feature off."""
    host = (host or "").strip()
    port = (port or "").strip() or str(DEFAULT_RUSTDESK_PORT)
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        return host, port, "Der Port muss eine Zahl zwischen 1 und 65535 sein."
    if not host:
        return "", int(port), None
    if "://" in host or "/" in host or ":" in host.strip("[]") and not _is_ipv6(host):
        return host, port, "Bitte nur den Servernamen oder die IP-Adresse eintragen, ohne http:// und ohne Port, z. B. rust.example.de."
    bare = host.strip("[]")
    if not (HOST_RE.match(bare) or _is_ipv6(bare)):
        return host, port, "Das ist kein gültiger Servername und keine gültige IP-Adresse."
    if bare.lower() in ("localhost", "localhost.localdomain") or _is_loopback(bare):
        return host, port, (
            "Loopback-Adressen funktionieren nicht: hbbs behandelt Verbindungen von dort auf diesem Port als "
            "Admin-Konsole. Läuft RustDesk auf demselben Docker-Host, nimm host.docker.internal "
            "(siehe README) oder die öffentliche Adresse des Servers."
        )
    return bare, int(port), None


def _is_ipv6(value):
    try:
        return ipaddress.ip_address(value.strip("[]")).version == 6
    except ValueError:
        return False


def _is_loopback(value):
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False
