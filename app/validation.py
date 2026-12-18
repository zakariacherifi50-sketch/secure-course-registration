"""Server-side allowlist input validation (REQ-SEC-05)."""
import re

USERNAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,31}$")
FULL_NAME_RE = re.compile(r"^[A-Za-z\u00C0-\u017F][A-Za-z\u00C0-\u017F .'\-]{1,79}$")
COURSE_CODE_RE = re.compile(r"^[A-Z]{2,4}[0-9]{3}$")
COURSE_TITLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ,.:()&\-]{2,99}$")
ALLOWED_GRADES = ("2.0", "3.0", "3.5", "4.0", "4.5", "5.0")
ALLOWED_ROLES = ("student", "teacher", "admin")


class ValidationError(ValueError):
    pass


def username(value: str | None) -> str:
    v = (value or "").strip().lower()
    if not USERNAME_RE.fullmatch(v):
        raise ValidationError("Username must be 3-32 characters: lowercase letters, digits, underscore.")
    return v


def full_name(value: str | None) -> str:
    v = (value or "").strip()
    if not FULL_NAME_RE.fullmatch(v):
        raise ValidationError("Full name contains invalid characters or has an invalid length.")
    return v


def course_code(value: str | None) -> str:
    v = (value or "").strip().upper()
    if not COURSE_CODE_RE.fullmatch(v):
        raise ValidationError("Course code must look like ABC123.")
    return v


def course_title(value: str | None) -> str:
    v = (value or "").strip()
    if not COURSE_TITLE_RE.fullmatch(v):
        raise ValidationError("Course title contains invalid characters or has an invalid length.")
    return v


def capacity(value: str | None) -> int:
    v = (value or "").strip()
    if not v.isdigit() or not 1 <= int(v) <= 500:
        raise ValidationError("Capacity must be a whole number between 1 and 500.")
    return int(v)


def grade(value: str | None) -> str:
    v = (value or "").strip()
    if v not in ALLOWED_GRADES:
        raise ValidationError("Grade must be one of: " + ", ".join(ALLOWED_GRADES))
    return v


def role(value: str | None) -> str:
    v = (value or "").strip()
    if v not in ALLOWED_ROLES:
        raise ValidationError("Invalid role.")
    return v


def csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in CSV exports (FIND-002)."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s
