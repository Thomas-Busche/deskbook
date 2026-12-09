"""Who may do what.

Roles:
    admin   – everything, including user and group management and all address books
    editor  – may create address books and manage the ones they own
    viewer  – read-only: sees books shared with them, never changes anything

Access to one address book, from lowest to highest:
    read   – see entries, connect, export
    write  – also add, edit and delete entries, import
    owner  – also rename, delete, share and transfer the book
"""

from flask import abort, g

from .db import get_db

ROLES = {
    "admin": "Administrator",
    "editor": "Benutzer",
    "viewer": "Nur lesen",
}

PERMISSIONS = {
    "read": "Lesen",
    "write": "Lesen & Schreiben",
}

LEVELS = {None: 0, "read": 1, "write": 2, "owner": 3}


def can_create_books(user):
    return user is not None and user["role"] in ("admin", "editor")


def book_access(user, book):
    """Return None, 'read', 'write' or 'owner' for this user on this book."""
    if user is None or book is None:
        return None
    if user["role"] == "admin":
        return "owner"
    level = None
    if book["owner_id"] == user["id"]:
        level = "owner"
    else:
        rows = get_db().execute(
            """
            SELECT permission FROM book_shares
            WHERE book_id = ?
              AND (user_id = ?
                   OR group_id IN (SELECT group_id FROM group_members WHERE user_id = ?))
            """,
            (book["id"], user["id"], user["id"]),
        ).fetchall()
        for row in rows:
            if LEVELS[row["permission"]] > LEVELS[level]:
                level = row["permission"]
    if level is not None and user["role"] == "viewer":
        level = "read"
    return level


def has_level(access, needed):
    return LEVELS[access] >= LEVELS[needed]


def load_book(book_id, needed="read"):
    """Fetch a book the current user may access at the needed level, else 404/403."""
    book = get_db().execute(
        """
        SELECT b.*, u.username AS owner_username, u.display_name AS owner_display
        FROM books b JOIN users u ON u.id = b.owner_id
        WHERE b.id = ?
        """,
        (book_id,),
    ).fetchone()
    if book is None:
        abort(404)
    access = book_access(g.user, book)
    if access is None:
        abort(404)  # do not reveal that the book exists
    if not has_level(access, needed):
        abort(403)
    return book, access


def accessible_books(user, min_level="read"):
    """All books the user can reach at min_level or higher, each with its access level."""
    db = get_db()
    base = """
        SELECT b.*, u.username AS owner_username, u.display_name AS owner_display,
               (SELECT COUNT(*) FROM entries e WHERE e.book_id = b.id) AS entry_count
        FROM books b JOIN users u ON u.id = b.owner_id
    """
    if user["role"] == "admin":
        rows = db.execute(base + " ORDER BY b.name COLLATE NOCASE").fetchall()
    else:
        rows = db.execute(
            base
            + """
            WHERE b.owner_id = ?
               OR b.id IN (SELECT book_id FROM book_shares
                           WHERE user_id = ?
                              OR group_id IN (SELECT group_id FROM group_members WHERE user_id = ?))
            ORDER BY b.name COLLATE NOCASE
            """,
            (user["id"], user["id"], user["id"]),
        ).fetchall()
    result = []
    for row in rows:
        access = book_access(user, row)
        if has_level(access, min_level):
            result.append((row, access))
    return result
