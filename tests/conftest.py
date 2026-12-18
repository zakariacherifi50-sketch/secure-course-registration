import pytest

from app import create_app
from app.db import create_user, get_db, init_db

PW = {
    "admin1": "Admin-Synthetic-Pass-01",
    "teacher1": "Teacher-Synthetic-Pass-01",
    "teacher2": "Teacher-Synthetic-Pass-02",
    "student1": "Student-Synthetic-Pass-01",
    "student2": "Student-Synthetic-Pass-02",
}


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_ENV", "testing")
    app = create_app({
        "TESTING": True,
        "DATABASE": str(tmp_path / "test.sqlite3"),
        "SESSION_COOKIE_SECURE": False,
        "SECRET_KEY": "test-only-secret-key-not-used-in-prod",
        "AUDIT_HMAC_KEY": "test-only-audit-key",
    })
    with app.app_context():
        init_db()
        ids = {}
        for u, role in [("admin1", "admin"), ("teacher1", "teacher"), ("teacher2", "teacher"),
                        ("student1", "student"), ("student2", "student")]:
            ids[u] = create_user(u, u.capitalize(), PW[u], role, must_change=False)
        db = get_db()
        db.execute("INSERT INTO courses (code,title,teacher_id,capacity,created_at) VALUES "
                   "('SSD101','Secure Software Development',?,30,'2026-01-01'),"
                   "('DBS301','Distributed Databases',?,1,'2026-01-01')", (ids["teacher1"], ids["teacher2"]))
        db.commit()
        app.config["IDS"] = ids
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(client):
    with client.session_transaction() as s:
        if "csrf" not in s:
            s["csrf"] = "test-csrf-token-value"
        return s["csrf"]


def login(client, username, password=None):
    return client.post("/login", data={"username": username, "password": password or PW[username],
                                       "csrf_token": csrf(client)})


def post(client, url, data=None, **kw):
    data = dict(data or {})
    data.setdefault("csrf_token", csrf(client))
    return client.post(url, data=data, **kw)


def query(app, sql, args=()):
    with app.app_context():
        return get_db().execute(sql, args).fetchall()
