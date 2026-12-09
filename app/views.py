"""Address books, entries, sharing, search, import and export."""

import csv
import io
import json
import re

from flask import (
    Blueprint,
    Response,
    abort,
    jsonify,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from . import rustdesk, settings
from .auth import login_required
from .db import audit, get_db
from .filters import normalize_device_id, normalize_tags, split_tags
from .perms import (
    PERMISSIONS,
    accessible_books,
    book_access,
    can_create_books,
    has_level,
    load_book,
)

bp = Blueprint("views", __name__)

MAX_IMPORT_ROWS = 5000


def _text(field, limit):
    return request.form.get(field, "").strip()[:limit]


def _like(term):
    return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _touch_book(book_id):
    get_db().execute("UPDATE books SET updated_at = datetime('now') WHERE id = ?", (book_id,))


# --- overview ----------------------------------------------------------------------------


@bp.get("/")
@login_required
def index():
    own, shared, others = [], [], []
    for book, access in accessible_books(g.user):
        if book["owner_id"] == g.user["id"]:
            own.append((book, access))
        elif g.user["role"] == "admin" and not _shared_with_me(book["id"]):
            others.append((book, access))
        else:
            shared.append((book, _direct_access(book)))
    return render_template(
        "index.html",
        own=own,
        shared=shared,
        others=others,
        can_create=can_create_books(g.user),
    )


def _shared_with_me(book_id):
    return get_db().execute(
        """
        SELECT 1 FROM book_shares
        WHERE book_id = ? AND (user_id = ?
              OR group_id IN (SELECT group_id FROM group_members WHERE user_id = ?))
        """,
        (book_id, g.user["id"], g.user["id"]),
    ).fetchone() is not None


def _direct_access(book):
    """Access level from shares alone (what an admin would have without admin rights)."""
    if g.user["role"] != "admin":
        return book_access(g.user, book)
    rows = get_db().execute(
        """
        SELECT permission FROM book_shares
        WHERE book_id = ? AND (user_id = ?
              OR group_id IN (SELECT group_id FROM group_members WHERE user_id = ?))
        """,
        (book["id"], g.user["id"], g.user["id"]),
    ).fetchall()
    return "write" if any(r["permission"] == "write" for r in rows) else "read"


# --- books -------------------------------------------------------------------------------


@bp.route("/books/new", methods=("GET", "POST"))
@login_required
def book_new():
    if not can_create_books(g.user):
        abort(403)
    if request.method == "POST":
        name = _text("name", 100)
        description = _text("description", 500)
        if not name:
            flash("Bitte einen Namen angeben.", "error")
            return render_template("book_form.html", book=None, name=name, description=description)
        db = get_db()
        cur = db.execute(
            "INSERT INTO books (owner_id, name, description) VALUES (?, ?, ?)",
            (g.user["id"], name, description),
        )
        audit("book.create", f"Adressbuch '{name}' (#{cur.lastrowid})")
        db.commit()
        flash(f"Adressbuch „{name}“ angelegt.", "success")
        return redirect(url_for("views.book", book_id=cur.lastrowid))
    return render_template("book_form.html", book=None, name="", description="")


@bp.get("/books/<int:book_id>")
@login_required
def book(book_id):
    book, access = load_book(book_id)
    q = request.args.get("q", "").strip()[:100]
    tag = request.args.get("tag", "").strip()[:40]
    sql = "SELECT e.*, u.username AS updated_by_name FROM entries e LEFT JOIN users u ON u.id = e.updated_by WHERE e.book_id = ?"
    params = [book_id]
    if q:
        compact = re.sub(r"\s+", "", q)
        sql += (
            " AND (e.name LIKE ? ESCAPE '\\' OR e.device_id LIKE ? ESCAPE '\\'"
            " OR e.tags LIKE ? ESCAPE '\\' OR e.note LIKE ? ESCAPE '\\')"
        )
        params += [_like(q), _like(compact), _like(q), _like(q)]
    sql += " ORDER BY e.name COLLATE NOCASE"
    entries = get_db().execute(sql, params).fetchall()
    if tag:
        entries = [e for e in entries if tag.lower() in (t.lower() for t in split_tags(e["tags"]))]
    all_tags = sorted(
        {t for row in get_db().execute("SELECT tags FROM entries WHERE book_id = ?", (book_id,)) for t in split_tags(row["tags"])},
        key=str.lower,
    )
    return render_template(
        "book.html",
        book=book,
        access=access,
        entries=entries,
        q=q,
        tag=tag,
        all_tags=all_tags,
        can_write=has_level(access, "write"),
        is_owner=has_level(access, "owner"),
        targets=[b for b, _ in accessible_books(g.user, "write") if b["id"] != book_id],
        online_status=bool(settings.rustdesk_target()[0]),
    )


@bp.route("/books/<int:book_id>/edit", methods=("GET", "POST"))
@login_required
def book_edit(book_id):
    book, _access = load_book(book_id, "owner")
    if request.method == "POST":
        name = _text("name", 100)
        description = _text("description", 500)
        if not name:
            flash("Bitte einen Namen angeben.", "error")
            return render_template("book_form.html", book=book, name=name, description=description)
        db = get_db()
        db.execute(
            "UPDATE books SET name = ?, description = ?, updated_at = datetime('now') WHERE id = ?",
            (name, description, book_id),
        )
        audit("book.update", f"Adressbuch #{book_id}: '{book['name']}' → '{name}'")
        db.commit()
        flash("Gespeichert.", "success")
        return redirect(url_for("views.book", book_id=book_id))
    return render_template("book_form.html", book=book, name=book["name"], description=book["description"])


@bp.route("/books/<int:book_id>/delete", methods=("GET", "POST"))
@login_required
def book_delete(book_id):
    book, _access = load_book(book_id, "owner")
    count = get_db().execute("SELECT COUNT(*) FROM entries WHERE book_id = ?", (book_id,)).fetchone()[0]
    if request.method == "POST":
        if request.form.get("confirm_name", "").strip() != book["name"]:
            flash("Der eingegebene Name stimmt nicht überein.", "error")
            return render_template("book_delete.html", book=book, count=count)
        db = get_db()
        db.execute("DELETE FROM books WHERE id = ?", (book_id,))
        audit("book.delete", f"Adressbuch '{book['name']}' (#{book_id}) mit {count} Einträgen")
        db.commit()
        flash(f"Adressbuch „{book['name']}“ gelöscht.", "success")
        return redirect(url_for("views.index"))
    return render_template("book_delete.html", book=book, count=count)


# --- sharing and ownership ---------------------------------------------------------------


@bp.route("/books/<int:book_id>/shares", methods=("GET", "POST"))
@login_required
def book_shares(book_id):
    book, _access = load_book(book_id, "owner")
    db = get_db()
    if request.method == "POST":
        target = request.form.get("target", "")
        permission = request.form.get("permission", "read")
        if permission not in PERMISSIONS:
            abort(400)
        kind, _, raw_id = target.partition(":")
        if kind not in ("user", "group") or not raw_id.isdigit():
            flash("Bitte einen Benutzer oder eine Gruppe auswählen.", "error")
            return redirect(url_for("views.book_shares", book_id=book_id))
        target_id = int(raw_id)
        if kind == "user":
            row = db.execute("SELECT id, username FROM users WHERE id = ?", (target_id,)).fetchone()
            if row is None or row["id"] == book["owner_id"]:
                abort(400)
            label = f"Benutzer '{row['username']}'"
            db.execute(
                "INSERT INTO book_shares (book_id, user_id, permission) VALUES (?, ?, ?) "
                "ON CONFLICT (book_id, user_id) DO UPDATE SET permission = excluded.permission",
                (book_id, target_id, permission),
            )
        else:
            row = db.execute("SELECT id, name FROM groups WHERE id = ?", (target_id,)).fetchone()
            if row is None:
                abort(400)
            label = f"Gruppe '{row['name']}'"
            db.execute(
                "INSERT INTO book_shares (book_id, group_id, permission) VALUES (?, ?, ?) "
                "ON CONFLICT (book_id, group_id) DO UPDATE SET permission = excluded.permission",
                (book_id, target_id, permission),
            )
        audit("book.share", f"Adressbuch '{book['name']}' (#{book_id}) mit {label} geteilt: {PERMISSIONS[permission]}")
        db.commit()
        flash(f"Geteilt mit {label.split(' ', 1)[1]}.", "success")
        return redirect(url_for("views.book_shares", book_id=book_id))

    shares = db.execute(
        """
        SELECT s.*, u.username, u.display_name, u.role, gr.name AS group_name
        FROM book_shares s
        LEFT JOIN users u ON u.id = s.user_id
        LEFT JOIN groups gr ON gr.id = s.group_id
        WHERE s.book_id = ?
        ORDER BY s.group_id IS NOT NULL, u.username COLLATE NOCASE, gr.name COLLATE NOCASE
        """,
        (book_id,),
    ).fetchall()
    users = db.execute(
        "SELECT id, username, display_name, role FROM users WHERE active = 1 AND id != ? ORDER BY username COLLATE NOCASE",
        (book["owner_id"],),
    ).fetchall()
    groups = db.execute("SELECT id, name FROM groups ORDER BY name COLLATE NOCASE").fetchall()
    return render_template("book_shares.html", book=book, shares=shares, users=users, groups=groups)


@bp.post("/books/<int:book_id>/shares/<int:share_id>/delete")
@login_required
def book_share_delete(book_id, share_id):
    book, _access = load_book(book_id, "owner")
    db = get_db()
    share = db.execute(
        """
        SELECT s.*, u.username, gr.name AS group_name FROM book_shares s
        LEFT JOIN users u ON u.id = s.user_id LEFT JOIN groups gr ON gr.id = s.group_id
        WHERE s.id = ? AND s.book_id = ?
        """,
        (share_id, book_id),
    ).fetchone()
    if share is None:
        abort(404)
    db.execute("DELETE FROM book_shares WHERE id = ?", (share_id,))
    who = f"Benutzer '{share['username']}'" if share["user_id"] else f"Gruppe '{share['group_name']}'"
    audit("book.unshare", f"Adressbuch '{book['name']}' (#{book_id}): Freigabe für {who} entfernt")
    db.commit()
    flash("Freigabe entfernt.", "success")
    return redirect(url_for("views.book_shares", book_id=book_id))


@bp.post("/books/<int:book_id>/transfer")
@login_required
def book_transfer(book_id):
    book, _access = load_book(book_id, "owner")
    db = get_db()
    raw = request.form.get("new_owner", "")
    if not raw.isdigit():
        abort(400)
    new_owner = db.execute(
        "SELECT * FROM users WHERE id = ? AND active = 1 AND role IN ('admin', 'editor')", (int(raw),)
    ).fetchone()
    if new_owner is None or new_owner["id"] == book["owner_id"]:
        flash("Bitte einen gültigen neuen Besitzer auswählen.", "error")
        return redirect(url_for("views.book_shares", book_id=book_id))
    old_owner_id = book["owner_id"]
    db.execute("UPDATE books SET owner_id = ?, updated_at = datetime('now') WHERE id = ?", (new_owner["id"], book_id))
    # The new owner no longer needs a share; the previous owner keeps write access.
    db.execute("DELETE FROM book_shares WHERE book_id = ? AND user_id = ?", (book_id, new_owner["id"]))
    db.execute(
        "INSERT INTO book_shares (book_id, user_id, permission) VALUES (?, ?, 'write') "
        "ON CONFLICT (book_id, user_id) DO UPDATE SET permission = 'write'",
        (book_id, old_owner_id),
    )
    audit("book.transfer", f"Adressbuch '{book['name']}' (#{book_id}) an '{new_owner['username']}' übertragen")
    db.commit()
    flash(f"Adressbuch an {new_owner['username']} übertragen. Du behältst Schreibrechte.", "success")
    if book_access(g.user, db.execute("SELECT * FROM books WHERE id = ?", (book_id,)).fetchone()) == "owner":
        return redirect(url_for("views.book_shares", book_id=book_id))
    return redirect(url_for("views.book", book_id=book_id))


# --- entries -----------------------------------------------------------------------------


def _entry_from_form():
    raw_id = request.form.get("device_id", "")
    data = {
        "device_id": normalize_device_id(raw_id),
        "raw_device_id": raw_id.strip()[:64],
        "name": _text("name", 100),
        "tags": normalize_tags(request.form.get("tags", "")),
        "note": _text("note", 2000),
    }
    errors = []
    if not data["device_id"]:
        errors.append("Die RustDesk-ID ist ungültig (3–32 Zeichen, Ziffern/Buchstaben, - oder _).")
    if not data["name"]:
        errors.append("Bitte einen Namen angeben.")
    return data, errors


def _load_entry(book_id, entry_id):
    entry = get_db().execute("SELECT * FROM entries WHERE id = ? AND book_id = ?", (entry_id, book_id)).fetchone()
    if entry is None:
        abort(404)
    return entry


@bp.route("/books/<int:book_id>/entries/new", methods=("GET", "POST"))
@login_required
def entry_new(book_id):
    book, _access = load_book(book_id, "write")
    if request.method == "POST":
        data, errors = _entry_from_form()
        db = get_db()
        if not errors and db.execute(
            "SELECT 1 FROM entries WHERE book_id = ? AND device_id = ?", (book_id, data["device_id"])
        ).fetchone():
            errors.append("Diese ID steht schon in diesem Adressbuch.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("entry_form.html", book=book, entry=None, data=data)
        db.execute(
            "INSERT INTO entries (book_id, device_id, name, tags, note, updated_by) VALUES (?, ?, ?, ?, ?, ?)",
            (book_id, data["device_id"], data["name"], data["tags"], data["note"], g.user["id"]),
        )
        _touch_book(book_id)
        audit("entry.create", f"'{data['name']}' ({data['device_id']}) in '{book['name']}' (#{book_id})")
        db.commit()
        flash(f"„{data['name']}“ hinzugefügt.", "success")
        if request.form.get("another"):
            return redirect(url_for("views.entry_new", book_id=book_id))
        return redirect(url_for("views.book", book_id=book_id))
    return render_template("entry_form.html", book=book, entry=None, data={})


@bp.route("/books/<int:book_id>/entries/<int:entry_id>/edit", methods=("GET", "POST"))
@login_required
def entry_edit(book_id, entry_id):
    book, _access = load_book(book_id, "write")
    entry = _load_entry(book_id, entry_id)
    if request.method == "POST":
        data, errors = _entry_from_form()
        db = get_db()
        if not errors and db.execute(
            "SELECT 1 FROM entries WHERE book_id = ? AND device_id = ? AND id != ?",
            (book_id, data["device_id"], entry_id),
        ).fetchone():
            errors.append("Diese ID steht schon in diesem Adressbuch.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("entry_form.html", book=book, entry=entry, data=data)
        db.execute(
            "UPDATE entries SET device_id = ?, name = ?, tags = ?, note = ?, "
            "updated_at = datetime('now'), updated_by = ? WHERE id = ?",
            (data["device_id"], data["name"], data["tags"], data["note"], g.user["id"], entry_id),
        )
        _touch_book(book_id)
        audit("entry.update", f"'{data['name']}' ({data['device_id']}) in '{book['name']}' (#{book_id})")
        db.commit()
        flash("Gespeichert.", "success")
        return redirect(url_for("views.book", book_id=book_id))
    return render_template("entry_form.html", book=book, entry=entry, data=dict(entry))


@bp.post("/books/<int:book_id>/entries/<int:entry_id>/delete")
@login_required
def entry_delete(book_id, entry_id):
    book, _access = load_book(book_id, "write")
    entry = _load_entry(book_id, entry_id)
    db = get_db()
    db.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
    _touch_book(book_id)
    audit("entry.delete", f"'{entry['name']}' ({entry['device_id']}) aus '{book['name']}' (#{book_id})")
    db.commit()
    flash(f"„{entry['name']}“ gelöscht.", "success")
    return redirect(url_for("views.book", book_id=book_id))


@bp.post("/books/<int:book_id>/entries/<int:entry_id>/copy")
@login_required
def entry_copy(book_id, entry_id):
    """Copy an entry into another book, or move it there (needs write on both)."""
    move = request.form.get("mode") == "move"
    book, _access = load_book(book_id, "write" if move else "read")
    entry = _load_entry(book_id, entry_id)
    raw = request.form.get("target_book", "")
    if not raw.isdigit():
        flash("Bitte ein Ziel-Adressbuch auswählen.", "error")
        return redirect(url_for("views.book", book_id=book_id))
    target, _target_access = load_book(int(raw), "write")
    if target["id"] == book_id:
        abort(400)
    db = get_db()
    if db.execute(
        "SELECT 1 FROM entries WHERE book_id = ? AND device_id = ?", (target["id"], entry["device_id"])
    ).fetchone():
        flash(f"Die ID steht schon in „{target['name']}“.", "error")
        return redirect(url_for("views.book", book_id=book_id))
    if move:
        db.execute(
            "UPDATE entries SET book_id = ?, updated_at = datetime('now'), updated_by = ? WHERE id = ?",
            (target["id"], g.user["id"], entry_id),
        )
        _touch_book(book_id)
    else:
        db.execute(
            "INSERT INTO entries (book_id, device_id, name, tags, note, updated_by) VALUES (?, ?, ?, ?, ?, ?)",
            (target["id"], entry["device_id"], entry["name"], entry["tags"], entry["note"], g.user["id"]),
        )
    _touch_book(target["id"])
    verb = "verschoben" if move else "kopiert"
    audit(
        "entry.move" if move else "entry.copy",
        f"'{entry['name']}' ({entry['device_id']}) von '{book['name']}' nach '{target['name']}' {verb}",
    )
    db.commit()
    flash(f"„{entry['name']}“ nach „{target['name']}“ {verb}.", "success")
    return redirect(url_for("views.book", book_id=book_id))


# --- search ------------------------------------------------------------------------------


@bp.get("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()[:100]
    results = []
    if q:
        books = {b["id"]: (b, a) for b, a in accessible_books(g.user)}
        if books:
            compact = re.sub(r"\s+", "", q)
            placeholders = ",".join("?" * len(books))
            rows = get_db().execute(
                f"""
                SELECT * FROM entries
                WHERE book_id IN ({placeholders})
                  AND (name LIKE ? ESCAPE '\\' OR device_id LIKE ? ESCAPE '\\'
                       OR tags LIKE ? ESCAPE '\\' OR note LIKE ? ESCAPE '\\')
                ORDER BY name COLLATE NOCASE
                LIMIT 500
                """,
                [*books.keys(), _like(q), _like(compact), _like(q), _like(q)],
            ).fetchall()
            results = [(row, books[row["book_id"]][0], books[row["book_id"]][1]) for row in rows]
    return render_template("search.html", q=q, results=results)


# --- import / export ---------------------------------------------------------------------

CSV_FIELDS = ["device_id", "name", "tags", "note"]


class _SemicolonDialect(csv.excel):
    delimiter = ";"


def _safe_filename(name):
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "adressbuch"
    return cleaned[:60]


@bp.get("/books/<int:book_id>/status")
@login_required
def book_status(book_id):
    """Online state of all devices in a book, asked live from hbbs (JSON, polled by app.js)."""
    load_book(book_id)
    host, port, _source = settings.rustdesk_target()
    if not host:
        resp = jsonify(available=False, reason="disabled")
    else:
        ids = [r["device_id"] for r in get_db().execute("SELECT device_id FROM entries WHERE book_id = ?", (book_id,))]
        try:
            states = rustdesk.online_states(host, port, ids)
            resp = jsonify(available=True, online=states)
        except rustdesk.StatusError:
            resp = jsonify(available=False, reason="unreachable")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.get("/books/<int:book_id>/transfer")
@login_required
def book_io(book_id):
    book, access = load_book(book_id)
    count = get_db().execute("SELECT COUNT(*) FROM entries WHERE book_id = ?", (book_id,)).fetchone()[0]
    return render_template(
        "book_io.html",
        book=book,
        access=access,
        count=count,
        can_write=has_level(access, "write"),
        max_rows=MAX_IMPORT_ROWS,
    )


@bp.get("/books/<int:book_id>/export.<fmt>")
@login_required
def book_export(book_id, fmt):
    book, _access = load_book(book_id)
    if fmt not in ("csv", "json"):
        abort(404)
    rows = get_db().execute(
        "SELECT device_id, name, tags, note FROM entries WHERE book_id = ? ORDER BY name COLLATE NOCASE",
        (book_id,),
    ).fetchall()
    filename = _safe_filename(book["name"])
    audit("book.export", f"Adressbuch '{book['name']}' (#{book_id}) als {fmt.upper()} exportiert")
    get_db().commit()
    if fmt == "json":
        payload = {
            "addressbook": book["name"],
            "description": book["description"],
            "entries": [dict(r) for r in rows],
        }
        return Response(
            json.dumps(payload, ensure_ascii=False, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}.json"'},
        )
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";")
    writer.writerow(CSV_FIELDS)
    for r in rows:
        writer.writerow([_csv_safe(r[f]) for f in CSV_FIELDS])
    return Response(
        "﻿" + out.getvalue(),  # BOM so Excel opens UTF-8 correctly
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}.csv"'},
    )


def _csv_safe(value):
    """Prevent spreadsheet formula injection when the file is opened in Excel."""
    value = value or ""
    if value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


IMPORT_ALIASES = {
    "device_id": {"device_id", "id", "rustdesk_id", "rustdesk-id", "geräte-id", "geraete-id"},
    "name": {"name", "alias", "bezeichnung"},
    "tags": {"tags", "tag", "gruppe"},
    "note": {"note", "notiz", "bemerkung", "beschreibung"},
}


class ImportProblem(ValueError):
    """The uploaded file cannot be read; the message is shown to the user."""


def _column_map(names):
    """Map our field names to the column/key names found in the file (first match wins)."""
    column = {}
    for raw in names:
        key = (raw or "").strip().lower()
        for target, aliases in IMPORT_ALIASES.items():
            if key in aliases and target not in column:
                column[target] = raw
    return column


def _read_csv(text):
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=";,	")
    except csv.Error:
        dialect = _SemicolonDialect
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    if not reader.fieldnames:
        raise ImportProblem("Die Datei ist leer.")
    return _column_map(reader.fieldnames), reader


def _read_json(text):
    """Accept Deskbook's own export ({"entries": [...]}) or a plain list of objects."""
    try:
        data = json.loads(text)
    except ValueError:
        raise ImportProblem("Die JSON-Datei ist fehlerhaft.") from None
    rows = data.get("entries") if isinstance(data, dict) else data
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise ImportProblem("Die JSON-Datei enthält keine Liste von Einträgen.")
    keys = []
    for row in rows[: MAX_IMPORT_ROWS]:
        keys += [k for k in row if k not in keys]
    for row in rows:
        if isinstance(row.get("tags"), list):
            row["tags"] = ", ".join(str(t) for t in row["tags"])
    return _column_map(keys), rows


def _cell(row, column, field):
    if field not in column:
        return ""
    value = row.get(column[field])
    return "" if value is None else str(value).strip().lstrip("'")


@bp.post("/books/<int:book_id>/import")
@login_required
def book_import(book_id):
    book, _access = load_book(book_id, "write")
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        flash("Bitte eine CSV- oder JSON-Datei auswählen.", "error")
        return redirect(url_for("views.book_io", book_id=book_id))
    raw = upload.read()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="replace")
    try:
        if upload.filename.lower().endswith(".json") or text.lstrip()[:1] in ("{", "["):
            column, rows = _read_json(text)
        else:
            column, rows = _read_csv(text)
    except ImportProblem as exc:
        flash(str(exc), "error")
        return redirect(url_for("views.book_io", book_id=book_id))
    if "device_id" not in column:
        flash("Spalte für die ID fehlt (erwartet: device_id oder id).", "error")
        return redirect(url_for("views.book_io", book_id=book_id))
    overwrite = request.form.get("overwrite") == "1"
    # Only fields that exist in the file are overwritten; a file with just IDs and names
    # keeps the tags and notes already stored.
    update_fields = [f for f in ("name", "tags", "note") if f in column]
    db = get_db()
    added = updated = skipped = invalid = 0
    for i, row in enumerate(rows):
        if i >= MAX_IMPORT_ROWS:
            flash(f"Nur die ersten {MAX_IMPORT_ROWS} Zeilen wurden importiert.", "warning")
            break
        device_id = normalize_device_id(_cell(row, column, "device_id"))
        if not device_id:
            invalid += 1
            continue
        values = {
            "name": _cell(row, column, "name")[:100] or device_id,
            "tags": normalize_tags(_cell(row, column, "tags")),
            "note": _cell(row, column, "note")[:2000],
        }
        existing = db.execute(
            "SELECT id FROM entries WHERE book_id = ? AND device_id = ?", (book_id, device_id)
        ).fetchone()
        if existing:
            if overwrite and update_fields:
                assignments = ", ".join(f"{f} = ?" for f in update_fields)
                db.execute(
                    f"UPDATE entries SET {assignments}, updated_at = datetime('now'), updated_by = ? WHERE id = ?",
                    [values[f] for f in update_fields] + [g.user["id"], existing["id"]],
                )
                updated += 1
            else:
                skipped += 1
            continue
        db.execute(
            "INSERT INTO entries (book_id, device_id, name, tags, note, updated_by) VALUES (?, ?, ?, ?, ?, ?)",
            (book_id, device_id, values["name"], values["tags"], values["note"], g.user["id"]),
        )
        added += 1
    _touch_book(book_id)
    summary = f"{added} neu, {updated} aktualisiert, {skipped} übersprungen, {invalid} ungültig"
    audit("book.import", f"Import in '{book['name']}' (#{book_id}): {summary}")
    db.commit()
    flash(f"Import abgeschlossen: {summary}.", "success")
    return redirect(url_for("views.book", book_id=book_id))
