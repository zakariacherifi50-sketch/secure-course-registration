"""Gunicorn hardening (FIND-004): do not disclose server software/version."""
import gunicorn

gunicorn.SERVER = "undisclosed"
bind = "0.0.0.0:8000"
workers = 2
accesslog = "-"
limit_request_line = 4094
limit_request_fields = 50
limit_request_field_size = 8190
timeout = 30
