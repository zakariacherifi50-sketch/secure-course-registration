"""Password hashing and policy.

Uses Argon2id from the argon2-cffi library (no home-made crypto, REQ-SEC-01).
Policy follows NIST SP 800-63B: length over complexity, blocklist of common
passwords, no password containing the username.
"""
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# OWASP-recommended Argon2id parameters (m=19 MiB, t=2, p=1)
_ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)

MIN_LEN = 12
MAX_LEN = 128

_COMMON = {
    "password1234", "123456789012", "qwertyuiop12", "letmein12345", "passwordpassword",
    "administrator", "welcome12345", "iloveyou1234", "changeme1234", "qwerty123456",
    "admin1234567", "password123!", "1234567890ab", "zaq12wsxcde3",
}

# Used to equalise timing when the username does not exist (anti-enumeration)
DUMMY_HASH = _ph.hash("dummy-password-for-timing-equalisation")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    return _ph.check_needs_rehash(stored_hash)


def policy_errors(password: str, username: str = "") -> list[str]:
    errors = []
    if len(password) < MIN_LEN:
        errors.append(f"Password must be at least {MIN_LEN} characters.")
    if len(password) > MAX_LEN:
        errors.append(f"Password must be at most {MAX_LEN} characters.")
    if password.lower() in _COMMON:
        errors.append("Password is too common.")
    if username and username.lower() in password.lower():
        errors.append("Password must not contain the username.")
    return errors
