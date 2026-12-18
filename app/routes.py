"""Student and teacher workflows."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from . import audit, validation
from .authz import can_drop_enrollment, can_grade_enrollment, can_view_roster, public, roles
from .db import get_db, utcnow

bp = Blueprint("main", __name__)


@bp.route("/health")
@public
def health():
    return {"status": "ok"}


@bp.route("/")
@public
def index():
    if g.user is None:
        return redirect(url_for("auth.login"))
    if g.user["must_change_password"]:
        return redirect(url_for("auth.change_password"))
    target = {"student": "main.courses", "teacher": "main.teach", "admin": "admin.users"}[g.user["role"]]
    return redirect(url_for(target))


# ---------------- student ----------------
@bp.route("/courses")
@roles("student")
def courses():
    rows = get_db().execute(
        "SELECT c.id, c.code, c.title, c.capacity, u.full_name AS teacher, "
        "(SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS enrolled, "
        "EXISTS(SELECT 1 FROM enrollments e WHERE e.course_id = c.id AND e.student_id = ?) AS mine "
        "FROM courses c JOIN users u ON u.id = c.teacher_id ORDER BY c.code",
        (g.user["id"],),
    ).fetchall()
    return render_template("courses.html", courses=rows)


@bp.route("/courses/<int:course_id>/enroll", methods=["POST"])
@roles("student")
def enroll(course_id: int):
    conn = get_db()
    # BEGIN IMMEDIATE serialises concurrent enrollments so capacity cannot be exceeded
    conn.execute("BEGIN IMMEDIATE")
    try:
        course = conn.execute("SELECT * FROM courses WHERE id = ?", (course_id,)).fetchone()
        if course is None:
            conn.rollback()
            abort(404)
        count = conn.execute("SELECT COUNT(*) FROM enrollments WHERE course_id = ?", (course_id,)).fetchone()[0]
        exists = conn.execute("SELECT 1 FROM enrollments WHERE course_id = ? AND student_id = ?",
                              (course_id, g.user["id"])).fetchone()
        if exists:
            conn.rollback()
            flash("You are already enrolled in this course.", "error")
            return redirect(url_for("main.courses"))
        if count >= course["capacity"]:
            conn.rollback()
            audit.log_event("enrollment.create", outcome="denied", target=f"course:{course_id}",
                            details={"reason": "full"})
            flash("This course is full.", "error")
            return redirect(url_for("main.courses"))
        conn.execute("INSERT INTO enrollments (student_id, course_id, enrolled_at) VALUES (?, ?, ?)",
                     (g.user["id"], course_id, utcnow()))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    audit.log_event("enrollment.create", target=f"course:{course_id}")
    flash(f"Enrolled in {course['code']}.", "info")
    return redirect(url_for("main.my_enrollments"))


@bp.route("/my/enrollments")
@roles("student")
def my_enrollments():
    rows = get_db().execute(
        "SELECT e.id, e.grade, e.enrolled_at, c.code, c.title FROM enrollments e "
        "JOIN courses c ON c.id = e.course_id WHERE e.student_id = ? ORDER BY c.code",
        (g.user["id"],),
    ).fetchall()
    return render_template("my_enrollments.html", enrollments=rows)


@bp.route("/enrollments/<int:enrollment_id>/drop", methods=["POST"])
@roles("student")
def drop(enrollment_id: int):
    conn = get_db()
    enr = conn.execute("SELECT * FROM enrollments WHERE id = ?", (enrollment_id,)).fetchone()
    # Object-level authorization (fix for FIND-001 / IDOR). Same 404 for "not found"
    # and "not yours" so identifiers of other students are not disclosed.
    if enr is None or not can_drop_enrollment(g.user, enr):
        audit.log_event("enrollment.drop", outcome="denied", target=f"enrollment:{enrollment_id}")
        abort(404)
    conn.execute("DELETE FROM enrollments WHERE id = ? AND student_id = ?", (enrollment_id, g.user["id"]))
    conn.commit()
    audit.log_event("enrollment.drop", target=f"enrollment:{enrollment_id}")
    flash("Enrollment dropped.", "info")
    return redirect(url_for("main.my_enrollments"))


# ---------------- teacher ----------------
@bp.route("/teach")
@roles("teacher")
def teach():
    rows = get_db().execute(
        "SELECT c.*, (SELECT COUNT(*) FROM enrollments e WHERE e.course_id = c.id) AS enrolled "
        "FROM courses c WHERE c.teacher_id = ? ORDER BY c.code",
        (g.user["id"],),
    ).fetchall()
    return render_template("teach.html", courses=rows)


@bp.route("/teach/courses/<int:course_id>")
@roles("teacher")
def roster(course_id: int):
    conn = get_db()
    course = conn.execute("SELECT * FROM courses WHERE id = ?", (course_id,)).fetchone()
    if course is None or not can_view_roster(g.user, course):
        audit.log_event("roster.view", outcome="denied", target=f"course:{course_id}")
        abort(404)
    rows = conn.execute(
        "SELECT e.id, e.grade, u.full_name, u.username FROM enrollments e "
        "JOIN users u ON u.id = e.student_id WHERE e.course_id = ? ORDER BY u.full_name",
        (course_id,),
    ).fetchall()
    return render_template("roster.html", course=course, enrollments=rows,
                           grades=validation.ALLOWED_GRADES)


@bp.route("/teach/enrollments/<int:enrollment_id>/grade", methods=["POST"])
@roles("teacher")
def set_grade(enrollment_id: int):
    """Protected workflow: grade submission (sensitive data, integrity critical)."""
    conn = get_db()
    enr = conn.execute(
        "SELECT e.*, c.teacher_id, c.id AS cid FROM enrollments e JOIN courses c ON c.id = e.course_id "
        "WHERE e.id = ?", (enrollment_id,)
    ).fetchone()
    if enr is None or not can_grade_enrollment(g.user, enr):
        audit.log_event("grade.set", outcome="denied", target=f"enrollment:{enrollment_id}")
        abort(404)
    try:
        new_grade = validation.grade(request.form.get("grade"))
    except validation.ValidationError as e:
        audit.log_event("input.rejected", outcome="denied", target=f"enrollment:{enrollment_id}",
                        details={"field": "grade"})
        flash(str(e), "error")
        return redirect(url_for("main.roster", course_id=enr["cid"]))
    conn.execute("UPDATE enrollments SET grade = ? WHERE id = ?", (new_grade, enrollment_id))
    conn.commit()
    audit.log_event("grade.set", target=f"enrollment:{enrollment_id}",
                    details={"old": enr["grade"], "new": new_grade})
    flash("Grade saved.", "info")
    return redirect(url_for("main.roster", course_id=enr["cid"]))
