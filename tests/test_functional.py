"""Functional tests of the main business workflows."""
from conftest import login, post, query


def test_student_enrolls_and_sees_course(client, app):
    assert login(client, "student1").status_code == 302
    r = post(client, "/courses/1/enroll")
    assert r.status_code == 302
    page = client.get("/my/enrollments").get_data(as_text=True)
    assert "SSD101" in page


def test_capacity_is_enforced(client, app):
    login(client, "student1")
    post(client, "/courses/2/enroll")  # capacity 1
    client2 = app.test_client()
    login(client2, "student2")
    post(client2, "/courses/2/enroll")
    assert len(query(app, "SELECT * FROM enrollments WHERE course_id = 2")) == 1


def test_double_enrollment_rejected(client, app):
    login(client, "student1")
    post(client, "/courses/1/enroll")
    post(client, "/courses/1/enroll")
    assert len(query(app, "SELECT * FROM enrollments WHERE course_id = 1")) == 1


def test_teacher_grades_own_student(client, app):
    login(client, "student1")
    post(client, "/courses/1/enroll")
    eid = query(app, "SELECT id FROM enrollments")[0]["id"]
    t = app.test_client()
    login(t, "teacher1")
    assert post(t, f"/teach/enrollments/{eid}/grade", {"grade": "4.5"}).status_code == 302
    assert query(app, "SELECT grade FROM enrollments WHERE id=?", (eid,))[0]["grade"] == "4.5"


def test_student_drops_own_enrollment(client, app):
    login(client, "student1")
    post(client, "/courses/1/enroll")
    eid = query(app, "SELECT id FROM enrollments")[0]["id"]
    post(client, f"/enrollments/{eid}/drop")
    assert query(app, "SELECT * FROM enrollments") == []


def test_admin_creates_course_and_user(client, app):
    login(client, "admin1")
    tid = app.config["IDS"]["teacher1"]
    post(client, "/admin/courses", {"code": "NET201", "title": "Network Security", "capacity": "20",
                                    "teacher_id": str(tid)})
    assert query(app, "SELECT * FROM courses WHERE code='NET201'")
    r = post(client, "/admin/users", {"username": "newstudent", "full_name": "New Student", "role": "student"})
    assert r.status_code == 200
    row = query(app, "SELECT must_change_password FROM users WHERE username='newstudent'")[0]
    assert row["must_change_password"] == 1


def test_admin_export_csv(client, app):
    login(client, "admin1")
    r = post(client, "/admin/export/enrollments.csv")
    assert r.status_code == 200
    assert r.mimetype == "text/csv"
