# Deliverable 5 — Security Testing Portfolio

## 1. Test plan
| Activity (section 10.1) | Tool / technique | Where | Blocking in CI | Evidence |
|---|---|---|---|---|
| Security unit and negative tests | pytest | `tests/` (65 tests) | yes | `reports/junit.xml` artifact |
| Authentication tests | pytest | `tests/test_auth.py` (14) | yes | junit |
| Authorization tests (vertical + horizontal) | pytest | `tests/test_authz.py` (24 incl. parameterised) | yes | junit |
| Input validation / injection | pytest | `tests/test_input_and_errors.py` | yes | junit |
| SAST | Bandit 1.9.4; Semgrep 1.190 (custom rules `.semgrep/` + community `p/python`, `p/flask`) | `sast` job | yes (Bandit Medium+, any Semgrep finding) | `evidence/FIND-003-*`, `sast-reports` artifact |
| DAST | OWASP ZAP 2.15.0 baseline against the running container; manual HTTP checks with curl | `dast` job | yes (FAIL alerts) | `zap-report` artifact, `evidence/FIND-004-*` |
| SCA | pip-audit 2.10 (PyPI advisory DB) on the hash-locked requirements | `sca-sbom` job | yes (`--strict`) | `evidence/pip-audit.*` |
| Secret scanning | Gitleaks 8.18.4, full git history | `secrets` job | yes | `gitleaks-report` artifact |
| Container / IaC scanning | Trivy 0.58.1 (image + Dockerfile config) | `container` job | yes (fixable HIGH/CRITICAL) | `trivy-reports` artifact |
| Fuzzing / property-based | Hypothesis: validators, CSV output, login endpoint with arbitrary Unicode | `tests/test_property_fuzz.py` | yes | junit |
| Manual code review | Review of every route against the authorization matrix; checklist in `.github/pull_request_template.md` | – | – | §3, findings below |
| Manual verification | Reproduction scripts and curl checks of selected findings | `scripts/repro_find001.py` | – | `evidence/` |

Scope and ethics: all testing ran **only** against local or CI-ephemeral instances with **synthetic** accounts. No public or institutional system was scanned (requirements §17).

## 2. Manual test cases
| ID | Test | Steps | Expected | Result |
|---|---|---|---|---|
| MT-01 | IDOR on drop | Student2 POSTs `/enrollments/<student1 id>/drop` | 404, record unchanged | Prototype: **FAIL** (FIND-001). After fix: PASS |
| MT-02 | Vertical escalation | Student GETs `/admin/users`, POSTs `/admin/users` role=admin | 403, no user created | PASS |
| MT-03 | Teacher cross-course grading | teacher2 POSTs grade for a SSD101 enrollment | 404 | PASS |
| MT-04 | Session replay after logout | Copy cookie, log out, replay | Redirect to login | PASS |
| MT-05 | CSRF | Submit a form without or with a forged token | 400 | PASS |
| MT-06 | Enumeration | Compare responses for `student1` and `nosuchuser` | Identical body and status | PASS |
| MT-07 | Error disclosure | Trigger an exception | Generic page with request id | PASS |
| MT-08 | Header review | `curl -D - /login` | CSP, XFO, nosniff, no server version | Prototype: banner `Server: gunicorn` (FIND-004). After fix: PASS |
| MT-09 | CSV export review | Inspect export code with formula payloads | Values neutralised | Mitigated during design (FIND-002) |
| MT-10 | Audit tampering | Edit an `audit_log` row in SQLite | `/admin/audit` shows integrity FAILED | PASS |

## 3. Manual code-review checklist (applied to all 20 routes)
Access declaration present · object ownership check · parameterized SQL · allowlist validation · state change only through POST + CSRF · audit event · no secrets in logs · generic errors. Result: one defect (FIND-001), which the negative test suite also detected.

## 4. Findings register
Classification values follow section 10.2: Confirmed vulnerability / False positive / Accepted risk / Mitigated risk / Deferred remediation / Informational.

### FIND-001 — IDOR on enrollment drop
| Field | Value |
|---|---|
| Source | Manual code review + negative authorization test (`test_student_cannot_drop_another_students_enrollment`) |
| Origin note | **Seeded deliberately** in the first prototype (commit `6ccd6fc`) to exercise the full section 10.3 remediation workflow. This is stated openly. |
| Component | `app/routes.py: drop()` — `POST /enrollments/<id>/drop` |
| Description | The prototype checked only that the caller had the *student* role, not that the enrollment belonged to them. Any student could delete any enrollment, including graded ones. |
| Reproduction | `python scripts/repro_find001.py` on commit `abf1452` → `RESULT: VULNERABLE (IDOR)`. Evidence: `evidence/FIND-001-repro-before.txt`, `evidence/FIND-001-before-fix.txt` (2 tests failing) |
| Impact | Integrity and availability of A3 enrollment records; a student could remove rivals from limited-capacity courses or erase graded records |
| Likelihood / exploitability | High: sequential integer IDs, trivial POST |
| Severity | **High** (CWE-639, OWASP A01:2021) |
| Root cause | Authorization only at function (role) level; missing object-level check. The prototype had no central policy for object ownership. |
| Remediation | Commit `042a0a8`: `authz.can_drop_enrollment()` (owner **and** not graded), 404 for not-found and not-owned, ownership repeated in the SQL `DELETE … WHERE id = ? AND student_id = ?` (defence in depth), denial logged |
| Retest | `evidence/FIND-001-repro-after.txt` → `NOT VULNERABLE`; `evidence/FIND-001-after-fix.txt` → 24/24 passed |
| Regression tests | `test_student_cannot_drop_another_students_enrollment`, `test_cannot_drop_after_grade` |
| Remaining risk | Low. New routes could repeat the mistake; reduced by the `can_*` pattern, PR checklist and CODEOWNERS review |
| Status | **Confirmed vulnerability → fixed and verified** |

### FIND-002 — CSV formula injection in enrollment export
| Field | Value |
|---|---|
| Source | Design review of the new export data flow (threat model v0.4, T-10) |
| Component | `app/admin.py: export_enrollments` |
| Description | Values beginning with `= + - @` would be evaluated as formulas when the admin opens the CSV in Excel |
| Reproduction | Unit test with payloads `=HYPERLINK(...)`, `+1+1`, `@SUM(A1)` |
| Impact / likelihood | Low: input validation already blocks these characters at the start of names and titles, so exploitation would need a second flaw |
| Severity | Low (CWE-1236) |
| Root cause | The export context needs its own output encoding, separate from HTML escaping |
| Remediation | `validation.csv_safe()` applied to every exported cell (implemented before release, commit `1311eaa`) |
| Retest / regression | `test_csv_formula_injection_neutralised`, Hypothesis `test_csv_safe_never_starts_with_formula_char` |
| Status | **Mitigated risk** (never released in vulnerable form) |

### FIND-003 — Exception silently swallowed in the error handler
| Field | Value |
|---|---|
| Source | SAST: Bandit B110 (CWE-703) **and** custom Semgrep rule `crs-silent-exception` |
| Component | `app/__init__.py: unhandled()` |
| Description | If writing the audit entry for a server error failed, the failure was ignored silently, so the loss of a security event would go unnoticed |
| Evidence | `evidence/FIND-003-bandit-before.txt`, `evidence/FIND-003-semgrep-before.txt` |
| Impact / likelihood | Loss of monitoring visibility; low likelihood |
| Severity | Low |
| Root cause | Overly defensive coding to avoid leaking errors |
| Remediation | Commit `9aa3626`: failure logged at WARNING with request id (still nothing shown to the client) |
| Retest | `evidence/FIND-003-bandit-after.txt` "No issues identified", Semgrep 0 findings. Both tools run in CI as regression guards |
| Status | **Confirmed weakness → fixed** |

### FIND-004 — Server software disclosure
| Field | Value |
|---|---|
| Source | Manual DAST (curl header review, MT-08). ZAP rule 10036 checks the same in CI |
| Component | Gunicorn response header |
| Evidence | `evidence/FIND-004-before.txt`: `Server: gunicorn` |
| Impact | Fingerprinting helps attackers pick exploits; no direct compromise |
| Severity | Low (CWE-200) |
| Root cause | Flask cannot remove a header that the WSGI server adds afterwards |
| Remediation | Commit `59f3dbb`: `gunicorn.conf.py` sets `gunicorn.SERVER = "undisclosed"` + request-line and header limits |
| Retest | `evidence/FIND-004-after.txt`: `Server: undisclosed` |
| Regression | `test_gunicorn_server_header_is_hidden` |
| Status | **Confirmed vulnerability → fixed** |

### FIND-005 — Unbounded growth of `login_attempts`
| Field | Value |
|---|---|
| Source | Manual code review |
| Description | Every login attempt is stored and never deleted. A long attack grows the table and slows the rate-limit query (index on ip, ts) |
| Severity | Low–Medium (availability) |
| Decision | **Deferred remediation**: scheduled cleanup (`DELETE … WHERE ts < now-90d`) as a cron job before production use; deadline: next release (v1.1). Tracked as R-05 |

### FIND-006 — Account lockout can be abused to lock out a victim
| Field | Value |
|---|---|
| Source | Threat modelling (T-01) |
| Description | An attacker who knows a username can keep the account locked for 15 minutes at a time |
| Decision | **Accepted risk**: brute-force protection is more valuable. Impact is limited (temporary, logged, admin can unlock by reset). Revisit with CAPTCHA or MFA (R-03) |

### FIND-007 — Audit-log tail truncation not detected
| Field | Value |
|---|---|
| Source | Design review of the HMAC chain |
| Description | Deleting the *newest* entries leaves a valid shorter chain |
| Decision | **Deferred remediation**: periodically export the latest `entry_hash` to external write-once storage or log shipping. Residual risk R-04 |

### FIND-008 — SCA result
pip-audit on all 12 locked packages: **no known vulnerabilities** (`evidence/pip-audit.txt`, 2026-12-18). **Informational.**

### FIND-009 — No MFA for privileged accounts
Design only (docs/03 §5.3). **Deferred remediation**, residual risk R-02.

### FIND-010 — Outdated OS packages and installer libraries in the container image
| Field | Value |
|---|---|
| Source | **Trivy 0.58.1 image scan in CI** (first pipeline run, commit `a4e55c6`), which blocked the pipeline |
| Component | Docker image based on `python:3.13-slim-bookworm` |
| Description | 18 HIGH OS findings with fixes available (util-linux CVE-2026-53613, glibc CVE-2026-136270, linux-pam CVE-2025-6020, shadow-utils CVE-2026-150246, zstd CVE-2026-124851, zlib CVE-2026-85091) plus 5 HIGH in Python libraries present only because of the bundled installer (msgpack CVE-2026-114613 / GHSA-6v7p-g79w-8964, setuptools CVE-2025-47273, urllib3 CVE-2026-97687 / CVE-2026-97689) |
| Evidence | `evidence/FIND-010-trivy-before.txt` |
| Impact / exploitability | Mostly local privilege escalation or DoS in binaries the app does not invoke (low reachability), but a container breakout chain could use them; the installer libraries are not used by the app at runtime |
| Severity | High (scanner), effective Medium (reachability) |
| Root cause | The base image tag lags behind Debian security updates; the runtime image kept build-time tools (pip, setuptools) it does not need |
| Remediation | Commit `14f561f`: `apt-get upgrade` of security updates during the build, then `pip uninstall pip setuptools wheel` from the runtime image (minimal attack surface) |
| Retest | Second CI run: Trivy `Total: 0 (HIGH: 0, CRITICAL: 0)` (`evidence/FIND-010-trivy-after.txt`) |
| Regression | The blocking Trivy job runs on every push; Dependabot (docker) proposes newer base images weekly |
| Status | **Confirmed vulnerability → fixed and verified** (see DEP-003) |

### FIND-011 — Semgrep `nan-injection` on CSRF comparison
| Field | Value |
|---|---|
| Source | Semgrep community rule `python.flask.security.injection.nan-injection` in CI (`evidence/FIND-011-semgrep-ci-before.txt`) |
| Component | `app/authz.py: _csrf_ok()` |
| Analysis (manual verification) | The rule targets `float()/complex()/bool()` casts of user input used in numeric comparisons. Here `bool(sent)` only tests that a **string** is non-empty; `bool("nan")` is simply `True` and the value must still equal the secret token in `hmac.compare_digest`. No NaN value can bypass the check |
| Classification | **False positive** |
| Action | The line was rewritten as an explicit emptiness check (`if not sent or not expected: return False`), which is clearer and leaves no rule suppression; CSRF tests (`test_post_without_csrf_token_rejected`, `test_post_with_wrong_csrf_token_rejected`) still pass |

### DAST result (ZAP baseline, CI)
`evidence/zap-baseline-summary.txt`: **FAIL 0, WARN 4, PASS 62**. Warnings triaged: 10111 *Authentication Request Identified* and 10112 *Session Management Response Identified* are informational detections; 10116 *ZAP is Out of Date* concerns the scanner image (pinned on purpose, DEP-004); 90033 *Loosely Scoped Cookie* is a **false positive**: the session cookie has no `Domain` attribute, which makes it host-only (the strictest scope). Classified as informational / false positive.

### CI-produced results
The `sast`, `secrets`, `container` and `dast` jobs produce the Semgrep community-rule, Gitleaks, Trivy and ZAP reports at each run. New material findings from those runs are added here using the same template. Each suppression goes in `.zap-rules.tsv` or `.trivyignore` and needs a written justification and an expiry date. Current suppressions: ZAP 10049 (informational cache notice, caused by the intentional `Cache-Control: no-store`); `.gitleaks.toml` allowlists only the synthetic test values (`*-Synthetic-Pass-NN` and two early test-only key strings in commit `2ddc885`, later replaced by random keys). None of these is a real credential.

## 5. Summary
| Classification | Count | IDs |
|---|---|---|
| Confirmed → fixed and retested | 4 | FIND-001, 003, 004, 010 |
| Mitigated risk | 1 | FIND-002 |
| Deferred remediation | 3 | FIND-005, 007, 009 |
| Accepted risk | 1 | FIND-006 |
| Informational | 1 | FIND-008 |
| False positive | 2 | FIND-011, ZAP 90033 |
