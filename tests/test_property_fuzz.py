"""Property-based testing / focused fuzzing with Hypothesis (section 10.1)."""
from hypothesis import HealthCheck, given, settings, strategies as st

from app import validation
from conftest import csrf

ANY_TEXT = st.text(max_size=200)


@given(ANY_TEXT)
def test_username_validator_only_accepts_allowlist(s):
    try:
        v = validation.username(s)
    except validation.ValidationError:
        return
    assert validation.USERNAME_RE.fullmatch(v)


@given(ANY_TEXT)
def test_grade_validator_only_accepts_allowed_values(s):
    try:
        v = validation.grade(s)
    except validation.ValidationError:
        return
    assert v in validation.ALLOWED_GRADES


@given(ANY_TEXT)
def test_csv_safe_never_starts_with_formula_char(s):
    out = validation.csv_safe(s)
    assert not out or out[0] not in "=+-@\t\r"


@given(ANY_TEXT)
def test_capacity_validator_bounds(s):
    try:
        v = validation.capacity(s)
    except validation.ValidationError:
        return
    assert 1 <= v <= 500


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(username=st.text(max_size=80), password=st.text(max_size=150))
def test_login_never_crashes_on_arbitrary_input(client, username, password):
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": csrf(client)})
    assert r.status_code in (401, 429)
