# Deliverable 3b — Threat Model and Secure Design Review

## 1. Method
**STRIDE per element**, applied to the data-flow diagram in docs/03 §3 (processes P1–P3, stores D1–D4, flows DF1–DF9, trust boundaries TB-1…TB-4). It is combined with the **misuse cases** in docs/02 §5. Risk = Likelihood × Impact on a 1–3 scale: 1–2 Low, 3–4 Medium, 6–9 High.

## 2. STRIDE per element (summary)
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| DF1 browser → gate (TB-1→TB-2) | T-01, T-07 | T-17 | – | T-02 | T-11 | – |
| P1 gate | T-07 | – | – | T-12 | T-11 | T-05 |
| P2 business logic | – | T-04, T-06, T-11 | T-14 | T-04 | – | T-04, T-05, T-06 |
| D1 users / sessions | – | – | – | T-03 | – | – |
| D2 courses / enrollments | – | T-08 | – | T-08 | – | – |
| D3 audit log | – | T-14 | T-14 | T-15 | – | – |
| DF8 HTML / CSV output | – | T-09, T-10 | – | T-12 | – | – |
| Environment secrets | – | – | – | T-13 | – | T-13 |
| TB-4 CI/CD + dependencies | T-19 | T-18, T-19 | – | T-13 | – | T-19 |
| Admin account | T-20 | – | – | – | – | T-20 |
| Recovery process | T-16 | – | – | – | – | – |

## 3. Threat register
Responsible person for all threats: **A. Z. Cherifi** (individual project). L = likelihood, I = impact.

| ID | STRIDE | Threat | Asset / component | Attack scenario | Existing controls | L | I | Risk | Mitigation | Status | Residual |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T-01 | S | Credential stuffing / brute force on `/login` | A4, P1 | A bot tries leaked password lists against `student*` accounts | Argon2id slows guessing | 3 | 3 | **High (9)** | Lockout after 5 failures, IP limit 30/15 min, audit of failures | Mitigated | Medium: distributed IPs; victim lock-out DoS (R-03) |
| T-02 | I | User enumeration | A1, `/login` | Attacker compares responses or timing for existing and non-existing usernames | – | 3 | 1 | Medium (3) | Identical message and status; dummy Argon2 verify for unknown, inactive and locked accounts | Mitigated | Low |
| T-03 | I | Offline cracking after a DB leak | A4, D1 | Backup file leaked, attacker runs hashcat | – | 2 | 3 | High (6) | Argon2id m=19 MiB, length-based policy, blocklist, rehash on login | Mitigated | Low |
| T-04 | E/T | **IDOR**: student drops another student's enrollment | A3, `POST /enrollments/<id>/drop` | Student2 enumerates IDs 1..n and posts drop | Role gate only (student role) | 3 | 3 | **High (9)** | `can_drop_enrollment` ownership check, 404 for others, ownership also in the SQL WHERE clause, regression test | **Mitigated (FIND-001)** | Low |
| T-05 | E | Vertical escalation: student or teacher calls admin routes, or a forgotten endpoint | A1–A6 | Student posts to `/admin/users` with role=admin | – | 2 | 3 | High (6) | `@roles` on every route, deny-by-default for undeclared routes, negative tests | Mitigated | Low |
| T-06 | E/T | Teacher grades or views another teacher's course | A2, `set_grade`, `roster` | Teacher2 posts a grade for an enrollment in SSD101 | Role gate | 2 | 3 | High (6) | `can_grade_enrollment`, `can_view_roster` | Mitigated | Low |
| T-07 | S | Session hijacking or fixation | A5 | Attacker plants a session id before login, or reuses a stolen cookie after logout | Signed cookie | 2 | 3 | High (6) | Server-side sessions, new token at login, HttpOnly/Secure/SameSite, idle and absolute timeout, revocation on logout, password change, reset, deactivation | Mitigated | Low |
| T-08 | T/I | SQL injection | D2, D1 | `' OR '1'='1` in username or grade | – | 2 | 3 | High (6) | 100 % parameterized queries, Semgrep rule, allowlist validation | Mitigated | Low |
| T-09 | T | Stored / reflected XSS | DF8, A5 | Malicious course title with an `<img onerror>` payload | – | 2 | 3 | High (6) | Jinja2 auto-escape, strict CSP without inline scripts, allowlist on titles and names | Mitigated | Low |
| T-10 | T | CSV formula injection in export | DF8, admin workstation | Value starting with `=` runs in Excel when the admin opens the export | – | 1 | 2 | Low (2) | `csv_safe` prefix, validation prevents leading `=` | Mitigated (FIND-002) | Low |
| T-11 | D/T | Resource exhaustion; race on last seat | A9, A3 | Huge POST bodies; 50 parallel enroll requests on a course with capacity 1 | – | 2 | 2 | Medium (4) | 16 KiB body limit, Gunicorn header limits, `BEGIN IMMEDIATE` transaction | Mitigated | Medium: no global rate limit for authenticated routes (R-05) |
| T-12 | I | Information disclosure through errors or banners | P1, DF8 | Trigger an exception to get a stack trace; fingerprint server version | – | 2 | 2 | Medium (4) | Generic error pages + request id, banner hidden, no debug | Mitigated (FIND-004) | Low |
| T-13 | I/E | Secret leakage (repo, logs, image) | A7 | `SECRET_KEY` committed to git, allowing session forgery | – | 2 | 3 | High (6) | Secrets only in env, fail-secure start, `.gitignore` `.env`, Gitleaks on full history, `.dockerignore` | Mitigated | Low |
| T-14 | R/T | Audit log tampering / repudiation | A6, D3 | Insider with DB access edits a grade-change entry | – | 2 | 3 | High (6) | HMAC chain, key outside DB, admin verification page | Mitigated | Medium: tail truncation (R-04) |
| T-15 | I | Sensitive data in logs | A6, A4 | Passwords or tokens written to the log during a failed login | – | 2 | 2 | Medium (4) | `_FORBIDDEN_KEYS` filter, only usernames logged, test checks the log for passwords | Mitigated | Low |
| T-16 | S | Account-recovery abuse | A4 | Social engineering of a reset; temporary password intercepted | – | 2 | 2 | Medium (4) | Admin-only reset, random temporary password, forced change, sessions revoked, event logged | Mitigated | Medium: depends on the admin verifying identity (procedure) |
| T-17 | T | CSRF on grade change, export, admin actions | A2, A3 | External page auto-submits a form to `/teach/enrollments/1/grade` | – | 2 | 3 | High (6) | Synchroniser token + SameSite=Strict + POST-only state changes | Mitigated | Low |
| T-18 | T/E | Vulnerable or malicious dependency | A8 | Known CVE in a transitive package; typosquatted package | – | 2 | 3 | High (6) | Hash-locked requirements, pip-audit blocking, SBOM, Dependabot, minimal dependencies | Mitigated | Medium: zero-days (R-06) |
| T-19 | T/E | CI/CD compromise | A8 | Malicious PR changes the workflow to steal tokens; hijacked tag of a third-party action | – | 2 | 3 | High (6) | `pull_request` (no secrets), read-only token, actions pinned by SHA, tools pinned by version, protected release environment, branch protection, CODEOWNERS | Mitigated | Low–Medium |
| T-20 | S/E | Admin account compromise | A1–A6 | Phished admin password | Lockout, audit | 2 | 3 | High (6) | MFA (TOTP) — design only | **Open (design)** | Medium (R-02) |

## 4. Risk assessment summary
Before mitigation: 13 High, 6 Medium, 1 Low. After mitigation: 0 High, 6 Medium residual (R-02 … R-06, T-16), the rest Low. Residual risks are listed in the final report §14.

## 5. Design decisions and residual-risk assumptions
1. Build CSRF, sessions and rate-limiting in-house (≈150 lines) instead of adding Flask-WTF, Flask-Login and Flask-Limiter. This is a trade-off between dependency attack surface and the risk of bugs in custom code. It is reduced by 30+ dedicated tests. No cryptographic primitive is built in-house: hashing, HMAC and random numbers come from `argon2-cffi`, `hmac`/`hashlib` and `secrets`. See DEP-001.
2. Return 404 rather than 403 for objects belonging to someone else, to avoid confirming that they exist.
3. Assumption: a TLS-terminating proxy sits in front. With `TRUSTED_PROXY_COUNT` set, the app trusts exactly that many `X-Forwarded-For` hops, so IP rate limiting sees the real client.
4. Assumption: the host and container runtime are not compromised. Host-level compromise is out of scope.

## 6. Threat-model maintenance log (how the model evolved)
| Version | Trigger (section 6.3) | Change |
|---|---|---|
| 0.1 | Initial design | DFD, STRIDE, T-01…T-13 |
| 0.2 | New component: audit log (new data store D3) | Added T-14, T-15; HMAC chain chosen over plain table |
| 0.3 | Authorization mechanism review: prototype had only a role gate on `drop` | T-04 rated High; **FIND-001** confirmed by negative test, object-level policy layer `can_*` introduced |
| 0.4 | New data flow: CSV export to the admin workstation | Added T-10 (FIND-002) |
| 0.5 | New dependency and deployment component: Gunicorn + Docker | Added T-11 header limits, T-12 banner (FIND-004), DEP-002 version floor |
| 0.6 | New external service: GitHub Actions | Added T-18, T-19; SHA pinning, read-only token, protected release environment |
| 0.7 | Recovery design | Added T-16; T-20 kept open, MFA design documented |
