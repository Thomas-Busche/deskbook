"""Administration: users, groups, settings and the activity log."""

import re
import secrets

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

from . import housekeeping, rustdesk, settings
from .auth import admin_required, clear_login_locks, validate_password
from .db import audit, get_db
from .perms import ROLES

bp = Blueprint("admin", __name__, url_prefix="/admin")

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")
AUDIT_PAGE_SIZE = 100


def _active_admin_count(exclude_id=None):
    sql = "SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1"
    params = []
    if exclude_id is not None:
        sql += " AND id != ?"
        params.append(exclude_id)
    return get_db().execute(sql, params).fetchone()[0]


def _load_user(user_id):
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    return user


def _set_groups(user_id, group_ids):
    db = get_db()
    valid = {row["id"] for row in db.execute("SELECT id FROM groups")}
    db.execute("DELETE FROM group_members WHERE user_id = ?", (user_id,))
    db.executemany(
        "INSERT INTO group_members (group_id, user_id) VALUES (?, ?)",
        [(gid, user_id) for gid in group_ids if gid in valid],
    )


def _form_ids(field):
    return {int(v) for v in request.form.getlist(field) if v.isdigit()}


# --- users -------------------------------------------------------------------------------


@bp.get("/users")
@admin_required
def users():
    rows = get_db().execute(
        """
        SELECT u.*,
               (SELECT COUNT(*) FROM books b WHERE b.owner_id = u.id) AS book_count,
               (SELECT GROUP_CONCAT(gr.name, ', ') FROM group_members gm
                  JOIN groups gr ON gr.id = gm.group_id WHERE gm.user_id = u.id) AS group_names
        FROM users u ORDER BY u.username COLLATE NOCASE
        """
    ).fetchall()
    return render_template("admin/users.html", users=rows, roles=ROLES)


@bp.route("/users/new", methods=("GET", "POST"))
@admin_required
def user_new():
    db = get_db()
    groups = db.execute("SELECT * FROM groups ORDER BY name COLLATE NOCASE").fetchall()
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        display_name = request.form.get("display_name", "").strip()[:100]
        role = request.form.get("role", "editor")
        password = request.form.get("password", "")
        generate = request.form.get("generate") == "1" or not password
        errors = []
        if not USERNAME_RE.match(username):
            errors.append("Benutzername: 2–64 Zeichen, Buchstaben, Ziffern sowie . _ @ -")
        elif db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            errors.append("Diesen Benutzernamen gibt es schon.")
        if role not in ROLES:
            errors.append("Ungültige Rolle.")
        if generate:
            password = secrets.token_urlsafe(12)
        elif (msg := validate_password(password, username)) is not None:
            errors.append(msg)
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template(
                "admin/user_form.html", user=None, groups=groups, roles=ROLES,
                form=request.form, member_of=_form_ids("groups"),
            )
        cur = db.execute(
            "INSERT INTO users (username, display_name, password_hash, role, must_change_password) "
            "VALUES (?, ?, ?, ?, 1)",
            (username, display_name, generate_password_hash(password), role),
        )
        _set_groups(cur.lastrowid, _form_ids("groups"))
        audit("user.create", f"Benutzer '{username}' angelegt (Rolle: {ROLES[role]})")
        db.commit()
        return render_template(
            "admin/password_shown.html", username=username, password=password, created=True
        )
    return render_template(
        "admin/user_form.html", user=None, groups=groups, roles=ROLES, form={}, member_of=set()
    )


@bp.route("/users/<int:user_id>/edit", methods=("GET", "POST"))
@admin_required
def user_edit(user_id):
    db = get_db()
    user = _load_user(user_id)
    groups = db.execute("SELECT * FROM groups ORDER BY name COLLATE NOCASE").fetchall()
    member_of = {r["group_id"] for r in db.execute("SELECT group_id FROM group_members WHERE user_id = ?", (user_id,))}
    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()[:100]
        role = request.form.get("role", user["role"])
        active = 1 if request.form.get("active") == "1" else 0
        if role not in ROLES:
            abort(400)
        losing_admin = user["role"] == "admin" and user["active"] and (role != "admin" or not active)
        if losing_admin and _active_admin_count(exclude_id=user_id) == 0:
            flash("Es muss mindestens ein aktiver Administrator bleiben.", "error")
            return redirect(url_for("admin.user_edit", user_id=user_id))
        if user_id == g.user["id"] and not active:
            flash("Du kannst dich nicht selbst deaktivieren.", "error")
            return redirect(url_for("admin.user_edit", user_id=user_id))
        db.execute(
            "UPDATE users SET display_name = ?, role = ?, active = ?, "
            "session_version = session_version + ? WHERE id = ?",
            (display_name, role, active, 1 if (not active and user["active"]) else 0, user_id),
        )
        _set_groups(user_id, _form_ids("groups"))
        changes = []
        if role != user["role"]:
            changes.append(f"Rolle {ROLES[user['role']]} → {ROLES[role]}")
        if active != user["active"]:
            changes.append("aktiviert" if active else "deaktiviert")
        audit("user.update", f"Benutzer '{user['username']}' geändert" + (": " + ", ".join(changes) if changes else ""))
        db.commit()
        flash("Gespeichert.", "success")
        return redirect(url_for("admin.users"))
    return render_template(
        "admin/user_form.html", user=user, groups=groups, roles=ROLES, form=dict(user), member_of=member_of
    )


@bp.post("/users/<int:user_id>/password")
@admin_required
def user_password(user_id):
    user = _load_user(user_id)
    password = request.form.get("password", "")
    if not password:
        password = secrets.token_urlsafe(12)
    elif (msg := validate_password(password, user["username"])) is not None:
        flash(msg, "error")
        return redirect(url_for("admin.user_edit", user_id=user_id))
    db = get_db()
    db.execute(
        "UPDATE users SET password_hash = ?, must_change_password = 1, "
        "session_version = session_version + 1 WHERE id = ?",
        (generate_password_hash(password), user_id),
    )
    # A reset also lifts a login lock for this user.
    clear_login_locks(user, password_checks=True)
    audit("user.password_reset", f"Passwort von '{user['username']}' zurückgesetzt")
    db.commit()
    return render_template("admin/password_shown.html", username=user["username"], password=password, created=False)


@bp.post("/users/<int:user_id>/2fa-reset")
@admin_required
def user_2fa_reset(user_id):
    """Turn off two-factor login for a user who lost their device."""
    user = _load_user(user_id)
    db = get_db()
    db.execute(
        "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL, totp_last_step = 0, "
        "session_version = session_version + 1 WHERE id = ?",
        (user_id,),
    )
    db.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
    audit("user.2fa_reset", f"2FA von '{user['username']}' zurückgesetzt")
    db.commit()
    flash(f"2FA von {user['username']} ist abgeschaltet. Die Einrichtung ist im eigenen Konto neu möglich.", "success")
    return redirect(url_for("admin.user_edit", user_id=user_id))


@bp.route("/users/<int:user_id>/delete", methods=("GET", "POST"))
@admin_required
def user_delete(user_id):
    user = _load_user(user_id)
    db = get_db()
    book_count = db.execute("SELECT COUNT(*) FROM books WHERE owner_id = ?", (user_id,)).fetchone()[0]
    if user_id == g.user["id"]:
        flash("Du kannst dich nicht selbst löschen.", "error")
        return redirect(url_for("admin.users"))
    if user["role"] == "admin" and user["active"] and _active_admin_count(exclude_id=user_id) == 0:
        flash("Der letzte aktive Administrator kann nicht gelöscht werden.", "error")
        return redirect(url_for("admin.users"))
    if request.method == "POST":
        if request.form.get("confirm_name", "").strip() != user["username"]:
            flash("Der eingegebene Benutzername stimmt nicht überein.", "error")
            return render_template("admin/user_delete.html", user=user, book_count=book_count)
        # The user's address books go to the administrator who deletes the account.
        db.execute("UPDATE books SET owner_id = ? WHERE owner_id = ?", (g.user["id"], user_id))
        db.execute("DELETE FROM book_shares WHERE user_id = ? AND book_id IN (SELECT id FROM books WHERE owner_id = ?)", (g.user["id"], g.user["id"]))
        db.execute("UPDATE entries SET updated_by = NULL WHERE updated_by = ?", (user_id,))
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        audit(
            "user.delete",
            f"Benutzer '{user['username']}' gelöscht, {book_count} Adressbuch/-bücher an '{g.user['username']}' übertragen",
        )
        db.commit()
        flash(f"Benutzer {user['username']} gelöscht.", "success")
        return redirect(url_for("admin.users"))
    return render_template("admin/user_delete.html", user=user, book_count=book_count)


# --- groups ------------------------------------------------------------------------------


@bp.get("/groups")
@admin_required
def groups():
    rows = get_db().execute(
        """
        SELECT gr.*,
               (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = gr.id) AS member_count,
               (SELECT COUNT(*) FROM book_shares s WHERE s.group_id = gr.id) AS share_count
        FROM groups gr ORDER BY gr.name COLLATE NOCASE
        """
    ).fetchall()
    return render_template("admin/groups.html", groups=rows)


def _group_form(group):
    db = get_db()
    group = dict(group) if group is not None else None
    users = db.execute(
        "SELECT id, username, display_name, role, active FROM users ORDER BY username COLLATE NOCASE"
    ).fetchall()
    members = set()
    if group is not None:
        members = {r["user_id"] for r in db.execute("SELECT user_id FROM group_members WHERE group_id = ?", (group["id"],))}
    if request.method == "POST":
        name = request.form.get("name", "").strip()[:64]
        description = request.form.get("description", "").strip()[:300]
        selected = _form_ids("members")
        valid_users = {u["id"] for u in users}
        if not name:
            flash("Bitte einen Namen angeben.", "error")
        else:
            clash = db.execute(
                "SELECT 1 FROM groups WHERE name = ? AND id != ?", (name, group["id"] if group else -1)
            ).fetchone()
            if clash:
                flash("Eine Gruppe mit diesem Namen gibt es schon.", "error")
            else:
                if group is None:
                    gid = db.execute("INSERT INTO groups (name, description) VALUES (?, ?)", (name, description)).lastrowid
                    audit("group.create", f"Gruppe '{name}' angelegt")
                else:
                    gid = group["id"]
                    db.execute("UPDATE groups SET name = ?, description = ? WHERE id = ?", (name, description, gid))
                    audit("group.update", f"Gruppe '{group['name']}' geändert" + (f" → '{name}'" if name != group["name"] else ""))
                db.execute("DELETE FROM group_members WHERE group_id = ?", (gid,))
                db.executemany(
                    "INSERT INTO group_members (group_id, user_id) VALUES (?, ?)",
                    [(gid, uid) for uid in selected if uid in valid_users],
                )
                db.commit()
                flash("Gespeichert.", "success")
                return redirect(url_for("admin.groups"))
        members = selected
        group = dict(group or {}, name=name, description=description)
    return render_template("admin/group_form.html", group=group, users=users, members=members)


@bp.route("/groups/new", methods=("GET", "POST"))
@admin_required
def group_new():
    return _group_form(None)


@bp.route("/groups/<int:group_id>/edit", methods=("GET", "POST"))
@admin_required
def group_edit(group_id):
    group = get_db().execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
    if group is None:
        abort(404)
    return _group_form(group)


@bp.post("/groups/<int:group_id>/delete")
@admin_required
def group_delete(group_id):
    db = get_db()
    group = db.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
    if group is None:
        abort(404)
    db.execute("DELETE FROM groups WHERE id = ?", (group_id,))
    audit("group.delete", f"Gruppe '{group['name']}' gelöscht (inkl. ihrer Freigaben)")
    db.commit()
    flash(f"Gruppe {group['name']} gelöscht.", "success")
    return redirect(url_for("admin.groups"))


# --- activity log ------------------------------------------------------------------------


@bp.route("/settings", methods=("GET", "POST"))
@admin_required
def settings_page():
    host, port, source = settings.rustdesk_target()
    form = {"rustdesk_host": host or "", "rustdesk_port": str(port)}
    test = None
    if request.method == "POST":
        action = request.form.get("action", "save")
        if action == "retention":
            days, error = settings.validate_retention(request.form.get("retention_days", "")[:10])
            if error:
                flash(error, "error")
                return redirect(url_for("admin.settings_page"))
            settings.save({settings.RETENTION_KEY: str(days)}, g.user["id"])
            audit("settings.retention", f"Protokoll aufbewahren: {f'{days} Tage' if days else 'unbegrenzt'}")
            get_db().commit()
            removed = housekeeping.run()
            msg = "Gespeichert."
            if removed:
                msg += f" {removed} ältere Protokolleinträge wurden gelöscht."
            flash(msg, "success")
            return redirect(url_for("admin.settings_page"))
        if action == "reset":
            settings.delete(settings.RUSTDESK_KEYS)
            rustdesk.clear_cache()
            audit("settings.rustdesk", "RustDesk-Server: Vorgabe aus der Docker-Konfiguration wiederhergestellt")
            get_db().commit()
            flash("Die Vorgabe aus der Docker-Konfiguration gilt wieder.", "success")
            return redirect(url_for("admin.settings_page"))
        form = {
            "rustdesk_host": request.form.get("rustdesk_host", "")[:255],
            "rustdesk_port": request.form.get("rustdesk_port", "")[:10],
        }
        new_host, new_port, error = settings.validate_rustdesk(form["rustdesk_host"], form["rustdesk_port"])
        if error:
            flash(error, "error")
        elif action == "test":
            if not new_host:
                flash("Für den Test bitte einen Server eintragen.", "error")
            else:
                try:
                    test = {"ok": True, "ms": rustdesk.ping(new_host, new_port), "target": f"{new_host}:{new_port}"}
                except rustdesk.StatusError as exc:
                    test = {"ok": False, "error": str(exc), "target": f"{new_host}:{new_port}"}
        else:
            settings.save({"rustdesk_host": new_host, "rustdesk_port": str(new_port)}, g.user["id"])
            rustdesk.clear_cache()
            detail = f"{new_host}:{new_port}" if new_host else "ausgeschaltet"
            audit("settings.rustdesk", f"RustDesk-Server für den Online-Status: {detail}")
            get_db().commit()
            flash("Gespeichert." if new_host else "Online-Status ausgeschaltet.", "success")
            return redirect(url_for("admin.settings_page"))
    return render_template(
        "admin/settings.html",
        form=form,
        source=source,
        active=(host, port),
        env_host=current_app.config["RUSTDESK_HOST"],
        env_port=current_app.config["RUSTDESK_PORT"],
        test=test,
        retention_days=settings.audit_retention_days(),
        retention_source=settings.retention_source(),
        env_retention=current_app.config["AUDIT_RETENTION_DAYS"],
        audit_stats=get_db().execute("SELECT COUNT(*) AS n, MIN(ts) AS oldest FROM audit_log").fetchone(),
    )


@bp.get("/audit")
@admin_required
def audit_log():
    q = request.args.get("q", "").strip()[:100]
    page = request.args.get("page", 1, type=int)
    sql = "FROM audit_log"
    params = []
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql += " WHERE username LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\'"
        params = [like] * 4
    db = get_db()
    total = db.execute("SELECT COUNT(*) " + sql, params).fetchone()[0]
    pages = max(1, (total + AUDIT_PAGE_SIZE - 1) // AUDIT_PAGE_SIZE)
    page = min(max(1, page), pages)
    rows = db.execute(
        "SELECT * " + sql + " ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [AUDIT_PAGE_SIZE, (page - 1) * AUDIT_PAGE_SIZE],
    ).fetchall()
    return render_template(
        "admin/audit.html", rows=rows, q=q, page=page, pages=pages, total=total,
        retention_days=settings.audit_retention_days(),
    )
