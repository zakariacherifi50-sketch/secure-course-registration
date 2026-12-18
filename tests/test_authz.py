"""Negative authorization tests: vertical + horizontal privilege escalation (REQ-SEC-03)."""
import pytest

from conftest import login, post, query


@pytest.mark.parametrize("url", ["/courses", "/my/enrollments", "/teach", "/admin/users", "/admin/audit"])
def test_unauthenticated_is_redirected_to_login(client, url):
    r = client.get(url)
    assert r.status_code == 302 and "/login" in r.headers["Location"]


@pytest.mark.parametrize("user,url", [
    ("student1", "/admin/users"), ("student1", "/admin/audit"), ("student1", "/teach"),
    ("teacher1", "/admin/users"), ("teacher1", "/courses"),
    ("admin1", "/courses"), ("admin1", "/teach"),
])
def test_vertical_escalation_denied(client, user, url):
    login(client, user)
    assert client.get(url).status_code == 403


def test_student_cannot_set_grade(client, app):
    login(client, "student1")
    post(client, "/courses/1/enroll")
    eid = query(app, "SELECT id FROM enrollments")[0]["id"]
    assert post(client, f"/teach/enrollments/{eid}/grade", {"grade": "5.0"}).status_code == 403
    assert query(app, "SELECT grade FROM enrollments")[0]["grade"] is None


def test_admin_cannot_set_grade_separation_of_duties(client, app):
    s = app.test_client()
    login(s, "student1")
    post(s, "/courses/1/enroll")
    eid = query(app, "SELECT id FROM enrollments")[0]["id"]
    login(client, "admin1")
    assert post(client, f"/teach/enrollments/{eid}/grade", {"grade": "5.0"}).status_code == 403


def test_student_cannot_create_users(client, app):
    login(client, "student1")
    r = post(client, "/admin/users", {"username": "evil", "full_name": "Evil User", "role": "admin"})
    assert r.status_code == 403
    assert query(app, "SELECT * FROM users WHERE username='evil'") == []


# ---- Regression test for FIND-001 (IDOR on enrollment drop) ----
def test_student_cannot_drop_another_students_enrollment(client, app):
    s1 = app.test_client()
    login(s1, "student1")
    post(s1, "/courses/1/enroll")
    victim_eid = query(app, "SELECT id FROM enrollments")[0]["id"]
    login(client, "student2")
    r = post(client, f"/enrollments/{victim_eid}/drop")
    assert r.status_code == 404
    assert len(query(app, "SELECT * FROM enrollments WHERE id=?", (victim_eid,))) == 1


def test_teacher_cannot_grade_other_teachers_course(client, app):
    s = app.test_client()
    login(s, "student1")
    post(s, "/courses/1/enroll")  # SSD101 belongs to teacher1
    eid = query(app, "SELECT id FROM enrollments")[0]["id"]
    login(client, "teacher2")
    assert post(client, f"/teach/enrollments/{eid}/grade", {"grade": "2.0"}).status_code == 404
    assert query(app, "SELECT grade FROM enrollments")[0]["grade"] is None


def test_teacher_cannot_view_other_roster(client):
    login(client, "teacher2")
    assert client.get("/teach/courses/1").status_code == 404


def test_cannot_drop_after_grade(client, app):
    login(client, "student1")
    post(client, "/courses/1/enroll")
    eid = query(app, "SELECT id FROM enrollments")[0]["id"]
    t = app.test_client()
    login(t, "teacher1")
    post(t, f"/teach/enrollments/{eid}/grade", {"grade": "2.0"})
    assert post(client, f"/enrollments/{eid}/drop").status_code == 404


def test_post_without_csrf_token_rejected(client, app):
    login(client, "student1")
    r = client.post("/courses/1/enroll", data={})
    assert r.status_code == 400
    assert query(app, "SELECT * FROM enrollments") == []


def test_post_with_wrong_csrf_token_rejected(client, app):
    login(client, "student1")
    assert client.post("/courses/1/enroll", data={"csrf_token": "forged"}).status_code == 400


def test_undeclared_endpoint_is_denied_by_default(app):
    @app.route("/forgotten-debug-endpoint")
    def forgotten():  # no @public / @roles declaration
        return "secret"
    c = app.test_client()
    login(c, "admin1")
    assert c.get("/forgotten-debug-endpoint").status_code == 403


def test_deactivated_user_loses_session(client, app):
    login(client, "student1")
    a = app.test_client()
    login(a, "admin1")
    post(a, f"/admin/users/{app.config['IDS']['student1']}/toggle")
    assert client.get("/courses").status_code == 302


def test_admin_cannot_deactivate_self(client, app):
    login(client, "admin1")
    post(client, f"/admin/users/{app.config['IDS']['admin1']}/toggle")
    assert query(app, "SELECT is_active FROM users WHERE username='admin1'")[0][0] == 1
