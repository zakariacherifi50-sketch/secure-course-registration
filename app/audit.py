"""Tamper-evident security audit log (REQ-SEC-10).

Each entry stores HMAC-SHA256(key, prev_hash || canonical_entry). Changing,
deleting or re-ordering any row breaks the chain, which verify_chain() detects.
Passwords, tokens and keys are never passed to this module.
"""
import hashlib
import hmac
import json

from flask import current_app, g, has_request_context, request

from .db import get_db, utcnow

GENESIS = "0" * 64
_FORBIDDEN_KEYS = {"password", "new_password", "token", "csrf_token", "secret", "hash"}


def _client_ip() -> str | None:
    return request.remote_addr if has_request_context() else None


def _canonical(row: dict) -> bytes:
    fields = ["ts", "actor_id", "actor_role", "event", "target", "outcome", "ip", "request_id", "details"]
    return json.dumps({k: row.get(k) for k in fields}, sort_keys=True, separators=(",", ":")).encode()


def _mac(prev_hash: str, row: dict) -> str:
    key = current_app.config["AUDIT_HMAC_KEY"].encode()
    return hmac.new(key, prev_hash.encode() + _canonical(row), hashlib.sha256).hexdigest()


def log_event(event: str, outcome: str = "success", target: str | None = None,
              details: dict | None = None, actor=None) -> None:
    if details:
        details = {k: v for k, v in details.items() if k.lower() not in _FORBIDDEN_KEYS}
    if actor is None and has_request_context():
        actor = getattr(g, "user", None)
    row = {
        "ts": utcnow(),
        "actor_id": actor["id"] if actor else None,
        "actor_role": actor["role"] if actor else None,
        "event": event,
        "target": target,
        "outcome": outcome,
        "ip": _client_ip(),
        "request_id": getattr(g, "request_id", None) if has_request_context() else None,
        "details": json.dumps(details, sort_keys=True) if details else None,
    }
    conn = get_db()
    last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS
    row["prev_hash"] = prev_hash
    row["entry_hash"] = _mac(prev_hash, row)
    conn.execute(
        "INSERT INTO audit_log (ts, actor_id, actor_role, event, target, outcome, ip, request_id, "
        "details, prev_hash, entry_hash) VALUES (:ts, :actor_id, :actor_role, :event, :target, "
        ":outcome, :ip, :request_id, :details, :prev_hash, :entry_hash)",
        row,
    )
    conn.commit()
    current_app.logger.info("AUDIT event=%s outcome=%s actor=%s target=%s rid=%s",
                            event, outcome, row["actor_id"], target, row["request_id"])


def verify_chain() -> tuple[bool, int | None]:
    """Return (ok, first_bad_id)."""
    prev = GENESIS
    for r in get_db().execute("SELECT * FROM audit_log ORDER BY id"):
        row = dict(r)
        if row["prev_hash"] != prev or not hmac.compare_digest(row["entry_hash"], _mac(prev, row)):
            return False, row["id"]
        prev = row["entry_hash"]
    return True, None
