"""Authentication, session and account security tests (REQ-SEC-01/02/04/11)."""
from datetime import datetime, timedelta, timezone

from conftest import PW, login, post, query
from app.passwords import policy_errors


def test_login_success_creates_server_session(client, app):
    r = login(client, "student1")
    assert r.status_code == 302
    assert len(query(app, "SELECT * FROM sessions")) == 1


def test_passwords_are_hashed_with_argon2id(app):
    h = query(app, "SELECT password_hash FROM users WHERE username='student1'")[0]["password_hash"]
    assert h.startswith("$argon2id$")
    assert PW["student1"] not in h


def test_wrong_password_and_unknown_user_give_same_response(client):
    r1 = login(client, "student1", "Wrong-Password-123")
    r2 = login(client, "nosuchuser", "Wrong-Password-123")
    assert r1.status_code == r2.status_code == 401
    assert r1.get_data() == r2.get_data()  # no user enumeration


def test_account_locks_after_5_failures(client, app):
    for _ in range(5):
        login(client, "student1", "Wrong-Password-123")
    r = login(client, "student1")  # correct password but locked
    assert r.status_code == 401
    assert query(app, "SELECT locked_until FROM users WHERE username='student1'")[0]["locked_until"]


def test_ip_rate_limit(client, app):
    app.config["IP_MAX_ATTEMPTS"] = 3
    for i in range(3):
        login(client, f"nouser{i}", "x" * 12)
    assert login(client, "student1").status_code == 429


def test_logout_invalidates_server_session(client, app):
    login(client, "student1")
    with client.session_transaction() as s:
        stolen = dict(s)
    post(client, "/logout")
    assert query(app, "SELECT * FROM sessions") == []
    # Replay the old (stolen) cookie contents
    with client.session_transaction() as s:
        s.update(stolen)
    assert client.get("/my/enrollments").status_code == 302  # redirected to login


def test_new_session_id_on_login_no_fixation(client):
    with client.session_transaction() as s:
        s["sid"] = "attacker-chosen-session-id"
    login(client, "student1")
    with client.session_transaction() as s:
        assert s["sid"] != "attacker-chosen-session-id"


def test_idle_timeout(client, app):
    login(client, "student1")
    old = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat(timespec="seconds")
    with app.app_context():
        from app.db import get_db
        get_db().execute("UPDATE sessions SET last_seen = ?", (old,))
        get_db().commit()
    assert client.get("/my/enrollments").status_code == 302
    assert query(app, "SELECT * FROM sessions") == []


def test_password_change_revokes_other_sessions(client, app):
    login(client, "student1")
    other = app.test_client()
    login(other, "student1")
    assert len(query(app, "SELECT * FROM sessions")) == 2
    new = "A-Brand-New-Synthetic-Pass-9"
    r = post(client, "/account/password", {"current_password": PW["student1"], "new_password": new,
                                            "confirm_password": new})
    assert r.status_code == 302
    assert len(query(app, "SELECT * FROM sessions")) == 1
    assert other.get("/my/enrollments").status_code == 302


def test_forced_password_change_after_admin_reset(client, app):
    login(client, "admin1")
    sid = app.config["IDS"]["student1"]
    post(client, f"/admin/users/{sid}/reset")
    assert query(app, "SELECT must_change_password FROM users WHERE id=?", (sid,))[0][0] == 1


def test_must_change_password_blocks_other_pages(client, app):
    with app.app_context():
        from app.db import get_db
        get_db().execute("UPDATE users SET must_change_password=1 WHERE username='student1'")
        get_db().commit()
    login(client, "student1")
    r = client.get("/courses")
    assert r.status_code == 302 and "/account/password" in r.headers["Location"]


def test_password_policy():
    assert policy_errors("short")
    assert policy_errors("password1234")
    assert policy_errors("student1-is-long-enough", "student1")
    assert policy_errors("Correct-Horse-Battery-42") == []


def test_cookie_flags_in_production(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "x" * 64)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "y" * 64)
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "p.sqlite3"))
    from app import create_app
    from app.db import create_user, init_db
    app = create_app()
    with app.app_context():
        init_db()
        create_user("student9", "Student Nine", "Student-Synthetic-Pass-09", "student", must_change=False)
    c = app.test_client()
    with c.session_transaction() as s:
        s["csrf"] = "t"
    r = c.post("/login", data={"username": "student9", "password": "Student-Synthetic-Pass-09", "csrf_token": "t"},
               base_url="https://localhost")
    cookie = r.headers.get("Set-Cookie")
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_production_refuses_to_start_without_secrets(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    from app import create_app
    import pytest
    with pytest.raises(RuntimeError):
        create_app()
