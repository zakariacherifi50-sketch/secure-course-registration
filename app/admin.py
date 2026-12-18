"""Administrator workflows: users, courses, export, audit log.

Separation of duties: the admin manages accounts and courses but cannot
enroll or grade (those routes are restricted to student / teacher roles).
"""
import csv
import io
import secrets

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for

from . import audit, validation
from .authz import revoke_all_sessions, roles
from .db import create_user, get_db, utcnow
from .passwords import hash_password

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/users", methods=["GET"])
@roles("admin")
def users():
    rows = get_db().execute(
        "SELECT id, username, full_name, role, is_active, must_change_password, locked_until, created_at "
        "FROM users ORDER BY role, username"
    ).fetchall()
    return render_template("admin_users.html", users=rows, roles=validation.ALLOWED_ROLES)


@bp.route("/users", methods=["POST"])
@roles("admin")
def create_user_view():
    try:
        username = validation.username(request.form.get("username"))
        full_name = validation.full_name(request.form.get("full_name"))
        role = validation.role(request.form.get("role"))
    except validation.ValidationError as e:
        audit.log_event("input.rejected", outcome="denied", details={"form": "create_user"})
        flash(str(e), "error")
        return redirect(url_for("admin.users"))
    if get_db().execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        flash("Username already exists.", "error")
        return redirect(url_for("admin.users"))
    temp = secrets.token_urlsafe(12)
    uid = create_user(username, full_name, temp, role, must_change=True)
    audit.log_event("admin.user_create", target=f"user:{uid}", details={"role": role})
    # Temporary password shown once to the admin; user must change it at first login.
    return render_template("admin_temp_password.html", username=username, temp_password=temp)


@bp.route("/users/<int:user_id>/reset", methods=["POST"])
@roles("admin")
def reset_password(user_id: int):
    """Account recovery: admin-assisted reset with forced change + session revocation."""
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    temp = secrets.token_urlsafe(12)
    conn.execute("UPDATE users SET password_hash = ?, must_change_password = 1, failed_logins = 0, "
                 "locked_until = NULL WHERE id = ?", (hash_password(temp), user_id))
    conn.commit()
    revoke_all_sessions(user_id)
    audit.log_event("admin.password_reset", target=f"user:{user_id}")
    return render_template("admin_temp_password.html", username=user["username"], temp_password=temp)


@bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@roles("admin")
def toggle_active(user_id: int):
    if user_id == g.user["id"]:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("admin.users"))
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    new_state = 0 if user["is_active"] else 1
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, user_id))
    conn.commit()
    if not new_state:
        revoke_all_sessions(user_id)
    audit.log_event("admin.user_active_change", target=f"user:{user_id}", details={"active": bool(new_state)})
    return redirect(url_for("admin.users"))


@bp.route("/courses", methods=["GET"])
@roles("admin")
def courses():
    conn = get_db()
    rows = conn.execute(
        "SELECT c.*, u.full_name AS teacher FROM courses c JOIN users u ON u.id = c.teacher_id ORDER BY c.code"
    ).fetchall()
    teachers = conn.execute("SELECT id, full_name FROM users WHERE role = 'teacher' AND is_active = 1 "
                            "ORDER BY full_name").fetchall()
    return render_template("admin_courses.html", courses=rows, teachers=teachers)


@bp.route("/courses", methods=["POST"])
@roles("admin")
def create_course():
    conn = get_db()
    try:
        code = validation.course_code(request.form.get("code"))
        title = validation.course_title(request.form.get("title"))
        cap = validation.capacity(request.form.get("capacity"))
        teacher_id = int(request.form.get("teacher_id", ""))
    except (validation.ValidationError, ValueError) as e:
        audit.log_event("input.rejected", outcome="denied", details={"form": "create_course"})
        flash(str(e) if isinstance(e, validation.ValidationError) else "Invalid teacher.", "error")
        return redirect(url_for("admin.courses"))
    t = conn.execute("SELECT 1 FROM users WHERE id = ? AND role = 'teacher' AND is_active = 1",
                     (teacher_id,)).fetchone()
    if t is None:
        flash("Invalid teacher.", "error")
        return redirect(url_for("admin.courses"))
    if conn.execute("SELECT 1 FROM courses WHERE code = ?", (code,)).fetchone():
        flash("Course code already exists.", "error")
        return redirect(url_for("admin.courses"))
    cur = conn.execute("INSERT INTO courses (code, title, teacher_id, capacity, created_at) VALUES (?, ?, ?, ?, ?)",
                       (code, title, teacher_id, cap, utcnow()))
    conn.commit()
    audit.log_event("admin.course_create", target=f"course:{cur.lastrowid}", details={"code": code})
    flash("Course created.", "info")
    return redirect(url_for("admin.courses"))


@bp.route("/export/enrollments.csv", methods=["POST"])
@roles("admin")
def export_enrollments():
    """Data export (logged). POST + CSRF so it cannot be triggered cross-site."""
    rows = get_db().execute(
        "SELECT c.code, c.title, s.username, s.full_name, e.grade, e.enrolled_at FROM enrollments e "
        "JOIN courses c ON c.id = e.course_id JOIN users s ON s.id = e.student_id ORDER BY c.code, s.username"
    ).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["course_code", "course_title", "student_username", "student_name", "grade", "enrolled_at"])
    for r in rows:
        w.writerow([validation.csv_safe(v) for v in r])
    audit.log_event("admin.data_export", target="enrollments", details={"rows": len(rows)})
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=enrollments.csv"})


@bp.route("/audit", methods=["GET"])
@roles("admin")
def audit_view():
    conn = get_db()
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    ok, bad = audit.verify_chain()
    return render_template("admin_audit.html", rows=rows, chain_ok=ok, bad_id=bad)
