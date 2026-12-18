"""Input validation, injection, error handling, headers and logging tests."""
import pytest

from conftest import login, post, query
from app import validation


@pytest.mark.parametrize("payload", ["' OR '1'='1", "admin1'--", "x'; DROP TABLE users;--"])
def test_sql_injection_in_login_has_no_effect(client, app, payload):
    r = login(client, payload, "' OR '1'='1")
    assert r.status_code == 401
    assert len(query(app, "SELECT * FROM users")) == 5


def test_invalid_grade_rejected(client, app):
    s = app.test_client()
    login(s, "student1")
    post(s, "/courses/1/enroll")
    eid = query(app, "SELECT id FROM enrollments")[0]["id"]
    login(client, "teacher1")
    post(client, f"/teach/enrollments/{eid}/grade", {"grade": "6.0'; --"})
    assert query(app, "SELECT grade FROM enrollments")[0]["grade"] is None


def test_xss_payload_rejected_by_validation(client, app):
    login(client, "admin1")
    post(client, "/admin/users", {"username": "xss", "full_name": "<script>alert(1)</script>", "role": "student"})
    assert query(app, "SELECT * FROM users WHERE username='xss'") == []


def test_output_is_html_escaped(client, app):
    with app.app_context():
        from app.db import get_db
        get_db().execute("UPDATE courses SET title='<img src=x onerror=alert(1)>' WHERE id=1")
        get_db().commit()
    login(client, "student1")
    page = client.get("/courses").get_data(as_text=True)
    assert "<img src=x" not in page and "&lt;img" in page


def test_role_allowlist(client, app):
    login(client, "admin1")
    post(client, "/admin/users", {"username": "root", "full_name": "Root User", "role": "superuser"})
    assert query(app, "SELECT * FROM users WHERE username='root'") == []


def test_request_size_limit(client):
    r = client.post("/login", data={"username": "a", "password": "x" * 20000})
    assert r.status_code == 413


def test_generic_500_without_stack_trace(app):
    from app.authz import public

    @app.route("/boom")
    @public
    def boom():
        raise RuntimeError("internal path /srv/secret SELECT * FROM users")
    app.config["PROPAGATE_EXCEPTIONS"] = False
    r = app.test_client().get("/boom")
    body = r.get_data(as_text=True)
    assert r.status_code == 500
    assert "Traceback" not in body and "SELECT" not in body and "/srv/secret" not in body


def test_security_headers(client):
    r = client.get("/login")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_csv_formula_injection_neutralised():
    # Regression test for FIND-002
    for bad in ["=HYPERLINK(\"http://evil\")", "+1+1", "-2+3", "@SUM(A1)"]:
        assert validation.csv_safe(bad).startswith("'")
    assert validation.csv_safe("Normal") == "Normal"


def test_audit_log_records_failures_without_passwords(client, app):
    login(client, "student1", "Wrong-Password-123")
    rows = query(app, "SELECT * FROM audit_log WHERE event='auth.login_failed'")
    assert rows
    blob = " ".join(str(dict(r)) for r in query(app, "SELECT * FROM audit_log"))
    assert "Wrong-Password-123" not in blob


def test_audit_chain_detects_tampering(client, app):
    login(client, "student1", "Wrong-Password-123")
    login(client, "student1")
    from app import audit
    with app.app_context():
        assert audit.verify_chain() == (True, None)
        from app.db import get_db
        get_db().execute("UPDATE audit_log SET outcome='success' WHERE id=1")
        get_db().commit()
        ok, bad = audit.verify_chain()
        assert not ok and bad == 1


def test_authz_denial_is_logged(client, app):
    login(client, "student1")
    client.get("/admin/users")
    assert query(app, "SELECT * FROM audit_log WHERE event='authz.denied'")


def test_gunicorn_server_header_is_hidden():
    # Regression test for FIND-004 (server software disclosure)
    import runpy
    import gunicorn
    original = gunicorn.SERVER
    try:
        runpy.run_path("gunicorn.conf.py")
        assert "gunicorn" not in gunicorn.SERVER.lower()
    finally:
        gunicorn.SERVER = original
