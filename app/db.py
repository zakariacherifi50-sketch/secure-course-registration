"""Database access. Only parameterized queries are used (REQ-SEC-06)."""
import secrets
import sqlite3
from datetime import datetime, timezone

import click
from flask import current_app, g


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DATABASE"], detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_e=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db() -> None:
    conn = get_db()
    with current_app.open_resource("schema.sql") as f:
        conn.executescript(f.read().decode("utf-8"))
    conn.commit()


def create_user(username: str, full_name: str, password: str, role: str,
                must_change: bool = True) -> int:
    from .passwords import hash_password
    conn = get_db()
    cur = conn.execute(
        "INSERT INTO users (username, full_name, password_hash, role, must_change_password, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (username, full_name, hash_password(password), role, 1 if must_change else 0, utcnow()),
    )
    conn.commit()
    return cur.lastrowid


@click.command("init-db")
def init_db_command():
    """Create the database tables."""
    init_db()
    click.echo("Database initialised.")


@click.command("seed-demo")
def seed_demo_command():
    """Create SYNTHETIC demo users and courses. Passwords are random and printed once."""
    init_db()
    conn = get_db()
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        click.echo("Database already contains users - not seeding.")
        return
    created = []
    for username, name, role in [
        ("admin1", "Demo Admin", "admin"),
        ("teacher1", "Demo Teacher One", "teacher"),
        ("teacher2", "Demo Teacher Two", "teacher"),
        ("student1", "Demo Student One", "student"),
        ("student2", "Demo Student Two", "student"),
    ]:
        pw = secrets.token_urlsafe(12)
        uid = create_user(username, name, pw, role, must_change=False)
        created.append((username, role, pw, uid))
    t1 = created[1][3]
    t2 = created[2][3]
    for code, title, teacher, cap in [
        ("SSD101", "Secure Software Development", t1, 30),
        ("NET201", "Network Security", t1, 25),
        ("DBS301", "Distributed Databases", t2, 2),
    ]:
        conn.execute(
            "INSERT INTO courses (code, title, teacher_id, capacity, created_at) VALUES (?, ?, ?, ?, ?)",
            (code, title, teacher, cap, utcnow()),
        )
    conn.commit()
    click.echo("Synthetic demo accounts (store these somewhere safe, they are not shown again):")
    for username, role, pw, _ in created:
        click.echo(f"  {role:8} {username:10} {pw}")


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    app.cli.add_command(seed_demo_command)
