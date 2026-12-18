"""Login, logout, password change (REQ-SEC-01, -02, -04, -11)."""
from datetime import datetime, timedelta, timezone

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from . import audit
from .authz import end_session, public, revoke_all_sessions, roles, start_session
from .db import get_db, utcnow
from .passwords import DUMMY_HASH, hash_password, needs_rehash, policy_errors, verify_password

bp = Blueprint("auth", __name__)

GENERIC_LOGIN_ERROR = "Invalid username or password, or the account is temporarily locked."


def _ip_rate_limited(ip: str) -> bool:
    since = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat(timespec="seconds")
    n = get_db().execute(
        "SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND ts >= ? AND success = 0", (ip, since)
    ).fetchone()[0]
    return n >= current_app.config["IP_MAX_ATTEMPTS"]


def _record_attempt(ip: str, username: str, success: bool) -> None:
    conn = get_db()
    conn.execute("INSERT INTO login_attempts (ip, username, ts, success) VALUES (?, ?, ?, ?)",
                 (ip, username[:64], utcnow(), 1 if success else 0))
    conn.commit()


@bp.route("/login", methods=["GET", "POST"])
@public
def login():
    if request.method == "GET":
        return render_template("login.html")

    ip = request.remote_addr or "unknown"
    username = (request.form.get("username") or "").strip().lower()[:64]
    password = request.form.get("password") or ""

    if _ip_rate_limited(ip):
        audit.log_event("auth.login_rate_limited", outcome="denied", target=username)
        abort(429)

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    now = datetime.now(timezone.utc)

    if user is None:
        verify_password(DUMMY_HASH, password)  # equalise timing (anti-enumeration)
        ok, reason = False, "unknown_user"
    elif not user["is_active"]:
        verify_password(DUMMY_HASH, password)
        ok, reason = False, "inactive"
    elif user["locked_until"] and datetime.fromisoformat(user["locked_until"]) > now:
        verify_password(DUMMY_HASH, password)
        ok, reason = False, "locked"
    else:
        ok = verify_password(user["password_hash"], password)
        reason = None if ok else "bad_password"

    _record_attempt(ip, username, ok)

    if not ok:
        if user is not None and reason == "bad_password":
            failures = user["failed_logins"] + 1
            locked_until = None
            if failures >= current_app.config["LOGIN_MAX_FAILURES"]:
                locked_until = (now + timedelta(minutes=current_app.config["LOGIN_LOCK_MIN"])).isoformat(
                    timespec="seconds")
                failures = 0
                audit.log_event("auth.account_locked", outcome="denied", target=username, actor=user)
            conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                         (failures, locked_until, user["id"]))
            conn.commit()
        audit.log_event("auth.login_failed", outcome="denied", target=username, details={"reason": reason})
        flash(GENERIC_LOGIN_ERROR, "error")
        return render_template("login.html"), 401

    if needs_rehash(user["password_hash"]):
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user["id"]))
    conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user["id"],))
    conn.commit()
    start_session(user["id"])
    audit.log_event("auth.login_success", target=username, actor=user)
    if user["must_change_password"]:
        return redirect(url_for("auth.change_password"))
    return redirect(url_for("main.index"))


@bp.route("/logout", methods=["POST"])
@roles("student", "teacher", "admin")
def logout():
    audit.log_event("auth.logout")
    end_session()
    return redirect(url_for("auth.login"))


@bp.route("/account/password", methods=["GET", "POST"])
@roles("student", "teacher", "admin")
def change_password():
    if request.method == "GET":
        return render_template("change_password.html")
    user = g.user
    current = request.form.get("current_password") or ""
    new = request.form.get("new_password") or ""
    confirm = request.form.get("confirm_password") or ""
    if not verify_password(user["password_hash"], current):
        audit.log_event("account.password_change", outcome="denied", details={"reason": "bad_current"})
        flash("Current password is incorrect.", "error")
        return render_template("change_password.html"), 400
    errors = policy_errors(new, user["username"])
    if new != confirm:
        errors.append("New passwords do not match.")
    if new == current:
        errors.append("New password must be different from the current one.")
    if errors:
        for e in errors:
            flash(e, "error")
        return render_template("change_password.html"), 400
    conn = get_db()
    conn.execute("UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                 (hash_password(new), user["id"]))
    conn.commit()
    # Invalidate every session (including other devices), then start a fresh one
    revoke_all_sessions(user["id"])
    start_session(user["id"])
    audit.log_event("account.password_change", actor=user)
    flash("Password changed.", "info")
    return redirect(url_for("main.index"))
