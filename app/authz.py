"""Centralised authentication + authorization (REQ-SEC-02, REQ-SEC-03).

Design:
* Every view MUST declare its access rule with @public or @roles(...).
  A view without a declaration is DENIED (deny by default / complete mediation).
* enforce_access() runs before every request: loads the server-side session,
  applies idle/absolute timeouts, verifies CSRF on state-changing requests,
  forces password change, then checks the role rule.
* Object-level rules (who may touch which enrollment/course) live in the
  can_* policy functions below so all ownership checks are in one place.
"""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import abort, current_app, g, redirect, request, session, url_for

from .db import get_db, utcnow

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


# ---------- view declarations ----------
def public(view):
    view._access = "public"
    return view


def roles(*allowed: str):
    def deco(view):
        view._access = frozenset(allowed)

        @wraps(view)
        def wrapper(*a, **kw):
            return view(*a, **kw)
        wrapper._access = view._access
        return wrapper
    return deco


# ---------- sessions ----------
def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(user_id: int) -> None:
    """Create a new server-side session (new id on every login: no fixation)."""
    session.clear()
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    absolute = now + timedelta(minutes=current_app.config["ABSOLUTE_TIMEOUT_MIN"])
    conn = get_db()
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, created_at, last_seen, expires_at) VALUES (?, ?, ?, ?, ?)",
        (_hash(token), user_id, now.isoformat(timespec="seconds"), now.isoformat(timespec="seconds"),
         absolute.isoformat(timespec="seconds")),
    )
    conn.commit()
    session["sid"] = token
    session["csrf"] = secrets.token_urlsafe(32)


def end_session() -> None:
    token = session.get("sid")
    if token:
        conn = get_db()
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash(token),))
        conn.commit()
    session.clear()


def revoke_all_sessions(user_id: int) -> None:
    conn = get_db()
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()


def _load_user():
    token = session.get("sid")
    if not token:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT s.token_hash, s.last_seen, s.expires_at, u.* FROM sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (_hash(token),),
    ).fetchone()
    if row is None:
        session.clear()
        return None
    now = datetime.now(timezone.utc)
    idle_limit = datetime.fromisoformat(row["last_seen"]) + timedelta(
        minutes=current_app.config["IDLE_TIMEOUT_MIN"])
    if now > datetime.fromisoformat(row["expires_at"]) or now > idle_limit or not row["is_active"]:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (row["token_hash"],))
        conn.commit()
        session.clear()
        return None
    conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (utcnow(), row["token_hash"]))
    conn.commit()
    return row


# ---------- CSRF ----------
def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def _csrf_ok() -> bool:
    sent = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf", "")
    if not sent or not expected:  # FIND-011 (Semgrep false positive): plain emptiness check
        return False
    return hmac.compare_digest(sent, expected)


# ---------- the gate ----------
def enforce_access():
    g.user = None
    if request.endpoint == "static":
        return None
    view = current_app.view_functions.get(request.endpoint) if request.endpoint else None
    if view is None:
        return None  # 404/405 handled by Flask
    access = getattr(view, "_access", None)

    if request.method not in SAFE_METHODS and not _csrf_ok():
        from .audit import log_event
        log_event("security.csrf_rejected", outcome="denied", target=request.path)
        abort(400)

    g.user = _load_user()
    if access == "public":
        return None
    if access is None:
        # Deny by default: undeclared endpoints are never reachable
        current_app.logger.error("Endpoint %s has no access declaration - denied", request.endpoint)
        abort(403)
    if g.user is None:
        return redirect(url_for("auth.login"))
    if g.user["must_change_password"] and request.endpoint not in ("auth.change_password", "auth.logout"):
        return redirect(url_for("auth.change_password"))
    if g.user["role"] not in access:
        from .audit import log_event
        log_event("authz.denied", outcome="denied", target=request.path,
                  details={"required": sorted(access)})
        abort(403)
    return None


# ---------- object-level policy ----------
def can_drop_enrollment(user, enrollment) -> bool:
    return user["role"] == "student" and enrollment["student_id"] == user["id"] and enrollment["grade"] is None


def can_grade_enrollment(user, enrollment) -> bool:
    return user["role"] == "teacher" and enrollment["teacher_id"] == user["id"]


def can_view_roster(user, course) -> bool:
    return user["role"] == "teacher" and course["teacher_id"] == user["id"]
