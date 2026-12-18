# Complete Security Test Catalogue

This catalogue lists **every security test** run on the Secure Course Registration System. It covers 65 automated tests, 7 scanning tools, and 11 manual tests. Results are from the final run on 18 December 2026: pytest locally and on Windows (65 passed, 0 failed) and GitHub Actions run `fab2f13`, where all jobs were green.

Legend: **REQ** = security requirement (docs/02), **T** = threat (docs/04), **FIND** = finding (docs/05).

## Part A — Automated tests (pytest, 65 test cases)

### A1. Authentication and password security (`tests/test_auth.py`, 14 tests)
| ID | Test | What it proves / attack simulated | REQ / T | Result |
|---|---|---|---|---|
| ST-01 | test_login_success_creates_server_session | A correct login creates one server-side session | REQ-04 | PASS |
| ST-02 | test_passwords_are_hashed_with_argon2id | Passwords are stored only as `$argon2id$` hashes, never plain text | REQ-01 / T-03 | PASS |
| ST-03 | test_wrong_password_and_unknown_user_give_same_response | Wrong password and unknown user get identical status and page (no username enumeration) | REQ-02 / T-02 | PASS |
| ST-04 | test_account_locks_after_5_failures | After 5 wrong passwords even the correct password is refused (account lock 15 min) | REQ-02 / T-01 | PASS |
| ST-05 | test_ip_rate_limit | Too many failed logins from one IP → HTTP 429 Too many requests | REQ-02 / T-01 | PASS |
| ST-06 | test_logout_invalidates_server_session | A stolen cookie replayed after logout no longer works | REQ-04 / T-07 | PASS |
| ST-07 | test_new_session_id_on_login_no_fixation | An attacker-planted session id is replaced at login (no session fixation) | REQ-04 / T-07 | PASS |
| ST-08 | test_idle_timeout | A session idle for over 15 minutes is deleted | REQ-04 / T-07 | PASS |
| ST-09 | test_password_change_revokes_other_sessions | Changing the password logs out all other devices | REQ-04 / T-07 | PASS |
| ST-10 | test_forced_password_change_after_admin_reset | After an admin reset the user must set a new password | REQ-11 / T-16 | PASS |
| ST-11 | test_must_change_password_blocks_other_pages | A user with a temporary password cannot open any other page | REQ-11 | PASS |
| ST-12 | test_password_policy | Short, common and username-containing passwords are rejected | REQ-01 | PASS |
| ST-13 | test_cookie_flags_in_production | Session cookie has `Secure`, `HttpOnly`, `SameSite=Strict` | REQ-04 / T-07 | PASS |
| ST-14 | test_production_refuses_to_start_without_secrets | Production does not start without SECRET_KEY / AUDIT_HMAC_KEY (fail secure) | REQ-09 / T-13 | PASS |

### A2. Authorization: negative tests (`tests/test_authz.py`, 24 test cases)
| ID | Test | What it proves / attack simulated | REQ / T | Result |
|---|---|---|---|---|
| ST-15–19 | test_unauthenticated_is_redirected_to_login (×5 pages) | Not logged in → `/courses`, `/my/enrollments`, `/teach`, `/admin/users` and `/admin/audit` all redirect to login | REQ-03 / T-05 | PASS |
| ST-20–26 | test_vertical_escalation_denied (×7 role/page pairs) | Student → admin pages and `/teach`; teacher → admin pages and `/courses`; admin → `/courses` and `/teach`: all return 403 | REQ-03 / T-05 | PASS |
| ST-27 | test_student_cannot_set_grade | A student forging a grade POST gets 403 and the grade is unchanged | REQ-03 / T-05 | PASS |
| ST-28 | test_admin_cannot_set_grade_separation_of_duties | Even the admin cannot grade (separation of duties) | REQ-03 / T-05 | PASS |
| ST-29 | test_student_cannot_create_users | A student cannot create an admin account | REQ-03 / T-05 | PASS |
| ST-30 | test_student_cannot_drop_another_students_enrollment | **IDOR regression (FIND-001):** student2 cannot delete student1's enrollment (404) | REQ-03 / T-04 | PASS |
| ST-31 | test_teacher_cannot_grade_other_teachers_course | Teacher2 cannot grade a student in teacher1's course | REQ-03 / T-06 | PASS |
| ST-32 | test_teacher_cannot_view_other_roster | Teacher2 cannot see teacher1's student list | REQ-03 / T-06 | PASS |
| ST-33 | test_cannot_drop_after_grade | A graded enrollment cannot be dropped (protects grade history) | REQ-03 / T-04 | PASS |
| ST-34 | test_post_without_csrf_token_rejected | Form without CSRF token → 400, nothing changed | REQ-12 / T-17 | PASS |
| ST-35 | test_post_with_wrong_csrf_token_rejected | Forged CSRF token → 400 | REQ-12 / T-17 | PASS |
| ST-36 | test_undeclared_endpoint_is_denied_by_default | A route without an access rule is refused (deny by default) | REQ-03 / T-05 | PASS |
| ST-37 | test_deactivated_user_loses_session | A deactivated user is logged out immediately | REQ-03 / T-07 | PASS |
| ST-38 | test_admin_cannot_deactivate_self | The admin cannot lock themselves out | REQ-03 | PASS |

### A3. Input validation, injection, errors and logging (`tests/test_input_and_errors.py`, 15 test cases)
| ID | Test | What it proves / attack simulated | REQ / T | Result |
|---|---|---|---|---|
| ST-39–41 | test_sql_injection_in_login_has_no_effect (×3 payloads) | `' OR '1'='1`, `admin1'--` and `DROP TABLE` in the login form have no effect | REQ-06 / T-08 | PASS |
| ST-42 | test_invalid_grade_rejected | Grade `6.0'; --` is refused by the allowlist | REQ-05 / T-08 | PASS |
| ST-43 | test_xss_payload_rejected_by_validation | `<script>alert(1)</script>` as a name is refused | REQ-05 / T-09 | PASS |
| ST-44 | test_output_is_html_escaped | Stored `<img onerror>` in a title is displayed as harmless text | REQ-06 / T-09 | PASS |
| ST-45 | test_role_allowlist | Role `superuser` is refused | REQ-05 | PASS |
| ST-46 | test_request_size_limit | A 20 KB body → 413 Request too large | REQ-07 / T-11 | PASS |
| ST-47 | test_generic_500_without_stack_trace | Errors show no stack trace, SQL or internal path | REQ-08 / T-12 | PASS |
| ST-48 | test_security_headers | CSP, X-Frame-Options DENY, nosniff are present | REQ-13 / T-09 | PASS |
| ST-49 | test_csv_formula_injection_neutralised | **Regression FIND-002:** `=HYPERLINK(...)` in export is neutralised | REQ-06 / T-10 | PASS |
| ST-50 | test_audit_log_records_failures_without_passwords | Failed logins are logged; no password appears in the log | REQ-10 / T-15 | PASS |
| ST-51 | test_audit_chain_detects_tampering | Editing one audit row breaks the HMAC chain and is detected | REQ-10 / T-14 | PASS |
| ST-52 | test_authz_denial_is_logged | Access-denied events are written to the audit log | REQ-10 | PASS |
| ST-53 | test_gunicorn_server_header_is_hidden | **Regression FIND-004:** server banner does not reveal "gunicorn" | REQ-13 / T-12 | PASS |

### A4. Functional tests through the full HTTP stack (`tests/test_functional.py`, 7 tests)
| ID | Test | What it proves | REQ / T | Result |
|---|---|---|---|---|
| ST-54 | test_student_enrolls_and_sees_course | Normal enrollment works | – | PASS |
| ST-55 | test_capacity_is_enforced | A full course cannot be over-booked (race-safe transaction) | REQ-07 / T-11 | PASS |
| ST-56 | test_double_enrollment_rejected | The same student cannot enroll twice | REQ-07 | PASS |
| ST-57 | test_teacher_grades_own_student | The protected grading workflow works for the right teacher | REQ-03 | PASS |
| ST-58 | test_student_drops_own_enrollment | A student can drop their own enrollment | REQ-03 | PASS |
| ST-59 | test_admin_creates_course_and_user | Admin workflows work; new users must change password | REQ-11 | PASS |
| ST-60 | test_admin_export_csv | Data export works (and is logged) | REQ-10 | PASS |

### A5. Fuzzing / property-based tests (`tests/test_property_fuzz.py`, Hypothesis, 5 tests, hundreds of random inputs each)
| ID | Test | Property checked with random Unicode input | REQ / T | Result |
|---|---|---|---|---|
| ST-61 | test_username_validator_only_accepts_allowlist | No accepted username is outside the allowlist | REQ-05 | PASS |
| ST-62 | test_grade_validator_only_accepts_allowed_values | Only 2.0–5.0 grades are ever accepted | REQ-05 | PASS |
| ST-63 | test_csv_safe_never_starts_with_formula_char | No exported cell ever starts with `= + - @` | REQ-06 / T-10 | PASS |
| ST-64 | test_capacity_validator_bounds | Capacity is always 1–500 | REQ-05 | PASS |
| ST-65 | test_login_never_crashes_on_arbitrary_input | Random usernames and passwords never cause a server error (only 401/429) | REQ-08 / T-11 | PASS |

**Total: 65 passed, 0 failed** (Linux CI, local Linux and Windows 11 / Python 3.15).

## Part B — Security scanning tools

| ID | Tool (version) | Type | What it scans | When it runs | First result | Final result |
|---|---|---|---|---|---|---|
| SC-01 | **Bandit** 1.9.4 | SAST | Python code for insecure patterns | every push (blocks on Medium+) | 1 Low (B110 silent exception) → **FIND-003** | **0 issues** |
| SC-02 | **Semgrep** 1.190 – 5 project rules | SAST | Routes without access rule, SQL string building, unsafe templates, debug mode, silent exceptions | every push | 1 finding (silent exception) → **FIND-003** | **0 findings** |
| SC-03 | **Semgrep** community `p/python` + `p/flask` (156 rules) | SAST | Known Python/Flask vulnerability patterns | every push | 1 finding (nan-injection) → **FIND-011, false positive** | **0 findings** |
| SC-04 | **Gitleaks** 8.18.4 | Secret scanning | Full git history for keys, passwords, tokens | every push | 0 leaks | **0 leaks** |
| SC-05 | **pip-audit** 2.10 | SCA | 12 locked dependencies against advisory databases | every push (blocks on any) | 0 known vulnerabilities | **0** (FIND-008) |
| SC-06 | **CycloneDX** 9.0 | SBOM | Generates the component list | every push + release | SBOM 1.6, 12 components | **generated** |
| SC-07 | **Trivy** 0.58.1 image scan | Container scanning | Docker image OS packages + Python libraries | every push (blocks on fixable HIGH/CRITICAL) | **23 HIGH** (18 OS + 5 Python) → **FIND-010** | **0 HIGH / 0 CRITICAL** |
| SC-08 | **Trivy** 0.58.1 config scan | IaC scanning | Dockerfile misconfiguration | every push | 0 | **0** |
| SC-09 | **OWASP ZAP** 2.15.0 baseline | DAST | Running container over HTTP (headers, cookies, CSRF, info leaks…) | every push | FAIL 0, WARN 4, PASS 62 | **FAIL 0** (4 warnings triaged as informational / false positive) |
| SC-10 | **Dependabot** | Dependency monitoring | pip, GitHub Actions, Docker | weekly | 6 update PRs opened | monitoring active |

## Part C — Manual security tests

| ID | Test | Steps | Expected | Result |
|---|---|---|---|---|
| MT-01 | IDOR on drop | Student2 POSTs `/enrollments/<student1 id>/drop` | 404, record unchanged | Prototype **FAIL** (FIND-001) → after fix **PASS** |
| MT-02 | Vertical escalation | Student opens `/admin/users` | 403 | PASS |
| MT-03 | Cross-course grading | Teacher2 opens teacher1's roster or grades | 404 | PASS |
| MT-04 | Session replay | Copy cookie, log out, replay | Redirect to login | PASS |
| MT-05 | CSRF | Submit a form without or with a forged token | 400 | PASS |
| MT-06 | Username enumeration | Compare responses for an existing and an unknown user | Identical | PASS |
| MT-07 | Error disclosure | Trigger an exception | Generic page + reference only | PASS |
| MT-08 | Header review | `curl -D - /login` | Security headers, no server version | Prototype `Server: gunicorn` (FIND-004) → **PASS** |
| MT-09 | CSV export review | Formula payloads in export | Neutralised | PASS (FIND-002) |
| MT-10 | Audit tampering | Edit an `audit_log` row in SQLite | Integrity check FAILED | PASS (demo video) |
| MT-11 | **Live brute-force / rate-limit check on Windows** | Repeated wrong logins on `http://127.0.0.1:5000` from one computer | Blocked with 429 | **PASS**: see screenshot below |

**MT-11 evidence**: after too many failed logins from the tester's own computer, the platform blocked further attempts with *429 – Too many requests* and a request reference for the log (`evidence/MT-11-live-rate-limit-429.png`):

![MT-11: live rate-limit check, HTTP 429](../evidence/MT-11-live-rate-limit-429.png)

## Part D — Summary

| Category | Count | Passed | Notes |
|---|---|---|---|
| Automated security and functional tests | 65 | 65 | 0 failed, also verified on Windows |
| Security scanning tools | 10 | all green in the final CI run | First run found FIND-010 (Trivy) and FIND-011 (Semgrep) |
| Manual tests | 11 | 11 | FIND-001 and FIND-004 failed before the fix |
| Findings triaged | 11 | – | 4 fixed and retested, 1 mitigated, 1 false positive (FIND-011; ZAP warning 90033 also triaged as false positive), 3 deferred, 1 accepted, 1 informational |
