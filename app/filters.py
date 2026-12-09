"""Template helpers: dates, device IDs, tags and RustDesk links."""

import re
from datetime import datetime, timezone
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from markupsafe import Markup

# RustDesk IDs are numeric, custom IDs may also contain letters, '-' and '_'.
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,31}$")


def normalize_device_id(raw):
    """Strip the spaces people type ('401 516 225'); return None if it is not a valid ID."""
    value = re.sub(r"\s+", "", raw or "")
    return value if DEVICE_ID_RE.match(value) else None


def normalize_tags(raw):
    seen = []
    for part in (raw or "").split(","):
        tag = part.strip()[:40]
        if tag and tag.lower() not in (t.lower() for t in seen):
            seen.append(tag)
    return ", ".join(seen[:20])


def split_tags(value):
    return [t.strip() for t in (value or "").split(",") if t.strip()]


def format_device_id(value):
    if value and value.isdigit():
        groups = []
        rest = value
        while len(rest) > 3:
            groups.insert(0, rest[-3:])
            rest = rest[:-3]
        groups.insert(0, rest)
        return " ".join(groups)
    return value


def rustdesk_link(device_id, action="connect"):
    safe = quote(device_id, safe="")
    if action == "file-transfer":
        return f"rustdesk://file-transfer/{safe}"
    # connection/new is understood by old and new clients alike
    return f"rustdesk://connection/new/{safe}"


def icon(name):
    """Inline SVG icon from the sprite in _icons.html."""
    return Markup('<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-%s"></use></svg>') % name


def init_app(app):
    try:
        tz = ZoneInfo(app.config["TIMEZONE"])
    except ZoneInfoNotFoundError:
        tz = timezone.utc

    def localtime(value):
        if not value:
            return "–"
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, timezone.utc).astimezone(tz).strftime("%d.%m.%Y %H:%M")
        try:
            dt = datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return value
        return dt.astimezone(tz).strftime("%d.%m.%Y %H:%M")

    app.jinja_env.filters["localtime"] = localtime
    app.jinja_env.filters["device_id"] = format_device_id
    app.jinja_env.filters["tags"] = split_tags
    app.jinja_env.globals["rustdesk_link"] = rustdesk_link
    app.jinja_env.globals["icon"] = icon
