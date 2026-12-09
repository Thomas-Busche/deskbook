"""Regular cleanup: old activity log entries, expired sessions and old login attempts.

Runs at most once an hour per worker process, at the start of a request. Nothing here
needs a scheduler or a second container.
"""

import logging
import sqlite3
import time

from flask import current_app

from . import settings
from .db import get_db

log = logging.getLogger("deskbook")

INTERVAL_SECONDS = 3600
_last_run = 0.0


def init_app(app):
    app.before_request(maybe_run)


def maybe_run():
    global _last_run
    now = time.time()
    if now - _last_run < INTERVAL_SECONDS:
        return
    _last_run = now
    try:
        run()
    except sqlite3.Error as exc:  # e.g. "database is locked": try again next hour
        log.warning("Aufräumen übersprungen: %s", exc)


def run():
    """Delete what is no longer needed. Returns the number of removed log entries."""
    db = get_db()
    cfg = current_app.config
    now = time.time()
    removed = 0
    days = settings.audit_retention_days()
    if days > 0:
        removed = db.execute(
            "DELETE FROM audit_log WHERE ts < datetime('now', ?)", (f"-{days} days",)
        ).rowcount
    db.execute(
        "DELETE FROM sessions WHERE created_at < ? OR (remember = 0 AND created_at < ?)",
        (now - cfg["REMEMBER_DAYS"] * 86400, now - cfg["SESSION_HOURS"] * 3600),
    )
    db.execute("DELETE FROM login_attempts WHERE ts < ?", (now - 24 * 3600,))
    db.commit()
    if removed:
        log.info("Aufräumen: %d Protokolleinträge älter als %d Tage gelöscht", removed, days)
    return removed
