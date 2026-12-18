# Deliverable 2 — Security Requirements Specification

## 1. Functional overview
CRS lets students enroll in courses, lets teachers grade students in their own courses, and lets administrators manage accounts and courses. All functions are reached through a web interface served by Flask behind Gunicorn. Data is stored in SQLite.

| ID | Business function | Role |
|---|---|---|
| F1 | Log in / log out / change password | all |
| F2 | Browse courses, enroll, drop | student |
| F3 | View own enrollments and grades | student |
| F4 | View roster of own course, set grade (**protected workflow**) | teacher |
| F5 | Create users, reset password, (de)activate account | admin |
| F6 | Create courses and assign teacher | admin |
| F7 | Export enrollments to CSV (data export) | admin |
| F8 | View and verify the audit log | admin |

## 2. Asset inventory
| ID | Asset | C | I | A | Location |
|---|---|---|---|---|---|
| A1 | Student personal data (name, username) | High | Med | Med | `users` table |
| A2 | Grades | Med | **High** | Med | `enrollments.grade` |
| A3 | Enrollment records | Low | High | Med | `enrollments` |
| A4 | Credentials (Argon2id hashes) | **High** | High | Med | `users.password_hash` |
| A5 | Session tokens | **High** | High | Low | cookie + `sessions` (SHA-256 only) |
| A6 | Audit log | Med | **High** | Med | `audit_log` |
| A7 | Application secrets | **High** | High | Med | environment variables |
| A8 | Source code, pipeline, release artifacts | Med | **High** | Med | GitHub |
| A9 | Service availability | – | – | High | container |

## 3. User roles
See docs/01 §2. The authorization matrix is in docs/03 §6.

## 4. Security and privacy requirements
Priority: **M** = must, **S** = should. Status: **Implemented** / **Partially** / **Design only**.

| ID | Requirement | Justification | Asset / threat | Pri | Acceptance criteria | Verification | Status |
|---|---|---|---|---|---|---|---|
| REQ-SEC-01 | Passwords are stored only as Argon2id hashes (m=19 MiB, t=2, p=1) from an established library. Policy: 12–128 characters, common passwords rejected, username not allowed inside the password. | A database leak must not expose passwords. NIST SP 800-63B, OWASP Password Storage. | A4 / T-03 | M | No plaintext in the database; hashes start with `$argon2id$`; weak passwords rejected | `test_passwords_are_hashed_with_argon2id`, `test_password_policy`, code review | Implemented |
| REQ-SEC-02 | Login resists automated attacks: account locked for 15 min after 5 failures; IP limited to 30 failed attempts per 15 min (HTTP 429); identical response for unknown user, wrong password and locked account (no enumeration). | Credential stuffing and brute force. | A4, A1 / T-01, T-02 | M | 6th attempt fails even with the correct password; same body and status for unknown or known user | `test_account_locks_after_5_failures`, `test_ip_rate_limit`, `test_wrong_password_and_unknown_user_give_same_response` | Implemented |
| REQ-SEC-03 | Every request passes a central server-side gate. Endpoints without an explicit access declaration are denied (deny by default). Object-level checks prevent horizontal escalation (student ↔ student, teacher ↔ teacher) and vertical escalation. | Broken access control is OWASP A01. | A1–A3 / T-04, T-05, T-06 | M | All negative authorization tests return 403/404 and data stays unchanged | `tests/test_authz.py` (17 tests), manual review, FIND-001 regression | Implemented |
| REQ-SEC-04 | Sessions are server-side: random 256-bit token, only its SHA-256 stored; new token at login (no fixation); 15 min idle and 8 h absolute timeout; invalidated at logout, password change, admin reset and deactivation. Cookie: `HttpOnly`, `Secure` (production), `SameSite=Strict`. | Session hijacking and fixation. | A5 / T-07 | M | Replayed cookie after logout is rejected; flags present in production | `test_logout_invalidates_server_session`, `test_new_session_id_on_login_no_fixation`, `test_idle_timeout`, `test_cookie_flags_in_production` | Implemented |
| REQ-SEC-05 | All untrusted input is validated on the server with allowlist rules (username, name, course code, title, capacity, grade, role). Integer route parameters are typed. | Injection and data corruption. | A1–A3 / T-08, T-09 | M | Invalid values rejected and logged as `input.rejected`; property tests never find accepted values outside the allowlist | `test_xss_payload_rejected_by_validation`, `test_invalid_grade_rejected`, `test_role_allowlist`, Hypothesis tests | Implemented |
| REQ-SEC-06 | Only parameterized SQL; Jinja2 auto-escaping for all output; strict CSP; CSV export neutralises formula characters. | SQL injection, XSS, CSV injection. | A1–A4 / T-08, T-09, T-10 | M | Injection payloads have no effect; output is escaped | `test_sql_injection_in_login_has_no_effect`, `test_output_is_html_escaped`, `test_csv_formula_injection_neutralised`, Semgrep rule `crs-sql-string-building` | Implemented |
| REQ-SEC-07 | Request bodies limited to 16 KiB; Gunicorn header limits; enrollment capacity enforced in a serialised transaction. | DoS and race conditions. | A9, A3 / T-11 | M | 413 for oversized body; capacity never exceeded | `test_request_size_limit`, `test_capacity_is_enforced` | Implemented |
| REQ-SEC-08 | Errors return a generic page with a request reference only; no stack traces, SQL, paths or secrets. | Information disclosure. | A7, A8 / T-12 | M | 500 page contains no internal details | `test_generic_500_without_stack_trace`, ZAP baseline | Implemented |
| REQ-SEC-09 | Secrets (`SECRET_KEY`, `AUDIT_HMAC_KEY`) come only from the environment. Production refuses to start without them. Development, test and CI generate separate random values. No secrets in code, logs or git history. | Secret leakage. | A7 / T-13 | M | App raises on missing secrets in production; Gitleaks finds nothing | `test_production_refuses_to_start_without_secrets`, Gitleaks job | Implemented |
| REQ-SEC-10 | Security events (login success and failure, lockout, authorization denial, CSRF rejection, input rejection, account changes, grade changes, admin operations, data export, server errors) are written to a tamper-evident HMAC hash-chained audit log, without passwords or tokens. Admins can verify integrity. | Accountability, non-repudiation, investigation. | A6 / T-14, T-15 | M | Tampering is detected; no secrets in the log | `test_audit_chain_detects_tampering`, `test_audit_log_records_failures_without_passwords`, `test_authz_denial_is_logged` | Implemented |
| REQ-SEC-11 | Account recovery is administrator-assisted: a random temporary password is shown once, a password change is forced at next login, and all sessions are revoked. | Insecure recovery is a common account-takeover path. | A4, A5 / T-16 | M | User is forced to change password; old sessions invalid | `test_forced_password_change_after_admin_reset`, `test_must_change_password_blocks_other_pages` | Implemented |
| REQ-SEC-12 | All state-changing requests require a valid per-session CSRF token (constant-time comparison) plus `SameSite=Strict`. | CSRF on grade change, export, admin actions. | A2, A3 / T-17 | M | POST without or with a wrong token gives 400 and no change | `test_post_without_csrf_token_rejected`, `test_post_with_wrong_csrf_token_rejected` | Implemented |
| REQ-SEC-13 | Security headers on every response: CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy, no-store, HSTS in production. Server banner hidden. | Clickjacking, XSS impact reduction, fingerprinting. | A1, A5 / T-09, T-12 | S | Headers present; ZAP baseline has no FAIL | `test_security_headers`, `test_gunicorn_server_header_is_hidden`, ZAP | Implemented |
| REQ-SEC-14 | Dependencies are locked with hashes, scanned (pip-audit) on every push, described in a CycloneDX SBOM and updated through Dependabot. The pipeline blocks on known vulnerabilities, fixable HIGH/CRITICAL container findings, secrets and SAST findings. | Supply-chain compromise. | A8 / T-18, T-19 | M | CI fails when a check fails | security-ci workflow, docs/07, docs/08 | Implemented |
| REQ-SEC-15 | Data minimisation: only username, full name, role, enrollments and grades are stored; no e-mail, address, PESEL or birth date. Demo and test data are synthetic. | GDPR minimisation, course ethics rules. | A1 | M | Schema review | Schema review (`app/schema.sql`) | Implemented |
| REQ-SEC-16 | Administrators should use MFA (TOTP, RFC 6238). | Admin compromise has the highest impact. | A1–A6 / T-20 | S | – | Design review (docs/03 §5.3) | **Design only** (residual risk R-02) |
| REQ-SEC-17 | Backup and recovery: daily copy of the SQLite file using the online backup API to separate storage, with a tested restore. | Availability and integrity after incidents. | A2, A3, A9 | S | Restore procedure documented | docs/08 §5 | Partially (procedure documented, not automated) |

## 5. Abuse and misuse cases
| ID | Misuse case | Actor | Countermeasure |
|---|---|---|---|
| MC-01 | A student drops another student's enrollment by changing the ID in the URL | Malicious student | REQ-SEC-03 object-level check (FIND-001) |
| MC-02 | A student sends a forged grade-change POST | Malicious student | REQ-SEC-03 role gate + `can_grade_enrollment` |
| MC-03 | A teacher grades students of another teacher's course | Dishonest teacher | `can_grade_enrollment` ownership check |
| MC-04 | An attacker tries leaked passwords against many accounts | External attacker | REQ-SEC-02 lockout + IP limit |
| MC-05 | An attacker finds valid usernames through different error messages | External attacker | REQ-SEC-02 identical responses, dummy-hash timing |
| MC-06 | A malicious page makes a logged-in teacher's browser change grades | External attacker | REQ-SEC-12 CSRF token + SameSite |
| MC-07 | An admin with database access deletes the log entries of their own actions | Malicious insider | REQ-SEC-10 HMAC chain (detected; key kept outside the database) |
| MC-08 | A course title `=HYPERLINK(...)` runs in the registrar's spreadsheet | Malicious data | REQ-SEC-06 CSV neutralisation (FIND-002) |
| MC-09 | Many students enroll in the last seat at the same moment | Students (race) | REQ-SEC-07 `BEGIN IMMEDIATE` transaction |
| MC-10 | A compromised dependency or CI action injects code | Supply-chain attacker | REQ-SEC-14 hashes, SHA-pinned actions, SCA |

## 6. Traceability matrix (requirement → threat → code → test)
| Requirement | Threats | Implementation | Tests / evidence |
|---|---|---|---|
| REQ-SEC-01 | T-03 | `app/passwords.py` | test_auth.py: hashed, policy |
| REQ-SEC-02 | T-01, T-02 | `app/auth.py: login, _ip_rate_limited` | test_auth.py: lockout, rate limit, enumeration |
| REQ-SEC-03 | T-04, T-05, T-06 | `app/authz.py: enforce_access, roles, can_*` | test_authz.py (all), FIND-001 evidence |
| REQ-SEC-04 | T-07 | `app/authz.py: start_session, _load_user, end_session` | test_auth.py: logout, fixation, idle, cookie |
| REQ-SEC-05 | T-08, T-09 | `app/validation.py` | test_input_and_errors.py, test_property_fuzz.py |
| REQ-SEC-06 | T-08, T-09, T-10 | parameterized SQL everywhere, Jinja2, `csv_safe` | SQLi/XSS/CSV tests, Semgrep |
| REQ-SEC-07 | T-11 | `MAX_CONTENT_LENGTH`, `gunicorn.conf.py`, `routes.enroll` | size limit, capacity tests |
| REQ-SEC-08 | T-12 | `app/__init__.py` error handlers | generic 500 test, ZAP |
| REQ-SEC-09 | T-13 | `app/__init__.py: _load_config`, `.env.example` | production-secret test, Gitleaks |
| REQ-SEC-10 | T-14, T-15 | `app/audit.py` | audit tests |
| REQ-SEC-11 | T-16 | `app/admin.py: reset_password` | reset tests |
| REQ-SEC-12 | T-17 | `app/authz.py: _csrf_ok` | CSRF tests |
| REQ-SEC-13 | T-09, T-12 | `app/__init__.py: _security_headers`, `gunicorn.conf.py` | header tests, FIND-004 |
| REQ-SEC-14 | T-18, T-19 | `requirements*.txt`, `.github/workflows/security-ci.yml` | CI runs, SBOM, pip-audit |
| REQ-SEC-15 | privacy | `app/schema.sql` | schema review |
| REQ-SEC-16 | T-20 | design only | – |
| REQ-SEC-17 | availability | docs/08 | procedure |
