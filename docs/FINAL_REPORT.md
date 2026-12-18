# Final Security Assurance Report
## Secure Course Registration System (CRS)

**Course:** Secure Software Development — WSB University
**Author:** Abdennour Zakaria Cherifi · student ID 59582 · Computer Science, first cycle
**Project type:** individual project
**Version assessed:** release candidate `v1.0.0` (git `main`)
**Date:** 18 December 2026

---

## 1. Executive summary
CRS is a web application for university course enrollment and grading with three roles: student, teacher and administrator. The project's goal was to show that security was engineered into every lifecycle phase, from requirements to release, not added at the end.

**What was built.** A Flask 3.1 application (≈1,000 lines of Python) with server-side sessions, Argon2id password hashing, a central deny-by-default authorization gate with object-level ownership checks, CSRF protection, allowlist input validation, a tamper-evident HMAC-chained audit log, a hardened non-root container, and a GitHub Actions pipeline. The pipeline runs tests, SAST, secret scanning, SCA, SBOM generation, container scanning and DAST, and blocks on critical findings.

**Evidence of security engineering.**
* 17 security requirements, each with acceptance criteria, a verification method and traceability to threats, code and tests.
* A STRIDE threat model of 20 project-specific threats. 13 were rated High before mitigation and none remain High after.
* 65 automated tests, including 24 negative authorization tests and property-based fuzzing with Hypothesis.
* 11 findings triaged: 4 confirmed issues fixed with before/after evidence and regression tests (one found by the CI container scan), 1 mitigated in design, 1 false positive, 3 deferred with deadlines, 1 accepted, 1 informational. The final CI run is fully green: 65 tests, Gitleaks clean, pip-audit clean, Trivy 0 HIGH/CRITICAL, ZAP 0 FAIL.
* 12 locked dependencies with hashes, a CycloneDX 1.6 SBOM, and 4 documented dependency-risk decisions. pip-audit reports no known vulnerabilities.

**Release recommendation:** **Conditional GO** for a controlled pilot (one faculty, synthetic or limited data), subject to the conditions in §15. The most important open items are MFA for administrators (R-02) and audit-log truncation detection (R-04).

## 2. Application scope and limitations
**In scope:** login/logout/password change; course browsing and enrollment with capacity control; drop of own ungraded enrollments; teacher rosters and grade submission (the protected workflow); administrator user and course management, password reset, account deactivation, CSV export, audit-log review and integrity verification; container deployment and the CI/CD pipeline.

**Out of scope and limitations:**
* No e-mail infrastructure, so account recovery is administrator-assisted rather than self-service.
* MFA is designed but not implemented (§14, R-02).
* SQLite supports only a single instance, with no high availability. Moving to PostgreSQL is needed for production scale.
* No public REST API; the external interface is the web UI.
* No file upload. This was a deliberate choice to keep the attack surface small.
* Individual project: peer code review (section 9) was replaced by documented self-review through pull requests with a security checklist.
* Substantial generative-AI assistance was used and is disclosed in `docs/09_ai_disclosure.md`.

## 3. Security objectives
| # | Objective | Measured by |
|---|---|---|
| O1 | Only the right person can see or change each enrollment and grade (**integrity of grades is the top priority**) | REQ-SEC-03, -10, -12; 24 authz tests |
| O2 | Credentials and sessions cannot be guessed, stolen or replayed in practice | REQ-SEC-01, -02, -04, -11 |
| O3 | Untrusted input cannot change queries, pages or exports | REQ-SEC-05, -06 |
| O4 | Every security-relevant action can be traced, and tampering is detectable | REQ-SEC-10 |
| O5 | No secret appears in code, images, logs or history | REQ-SEC-09 |
| O6 | Third-party code and the build pipeline are trustworthy and monitored | REQ-SEC-14 |
| O7 | Personal data is minimised and synthetic in all non-production use | REQ-SEC-15 |

## 4. Architecture overview
CRS runs as a single Gunicorn/Flask process group inside a Docker container under an unprivileged `crs` user. A TLS reverse proxy sits in front, and the SQLite database is on a dedicated volume. Secrets are injected as environment variables.

The request path is: **Gunicorn** (header limits, banner hidden) → **`authz.enforce_access`** (CSRF check → server-side session load with idle and absolute timeout → forced password change → role rule, deny by default) → **blueprint view** (allowlist validation, object-level `can_*` check, parameterized SQL) → **`audit.log_event`** (HMAC chain) → Jinja2 template (auto-escaped, strict CSP).

Four trust boundaries are modelled: TB-1 the user's browser (untrusted), TB-2 the application container, TB-3 the data store, and TB-4 the CI/CD platform and package registries. The full diagrams (system context, components, DFD, deployment, authentication sequence, authorization matrix, CI/CD flow) are in `docs/03_architecture.md`. The key design decisions and the security principles behind them are in docs/03 §10.

## 5. Security requirements
Seventeen requirements were defined from the asset inventory (A1–A9), the misuse cases (MC-01…MC-10) and the threat register. 15 are fully implemented, REQ-SEC-17 (backup) is partially implemented as a documented procedure, and REQ-SEC-16 (MFA) is design only.

| ID | Short title | Pri | Status | Verified by |
|---|---|---|---|---|
| 01 | Argon2id storage + password policy | M | ✔ | 2 tests + review |
| 02 | Brute force and enumeration resistance | M | ✔ | 3 tests |
| 03 | Central deny-by-default + object authorization | M | ✔ | 24 tests, FIND-001 |
| 04 | Server-side session lifecycle + cookie flags | M | ✔ | 5 tests |
| 05 | Server-side allowlist validation | M | ✔ | 4 tests + 4 property tests |
| 06 | Parameterized SQL, escaping, CSV safety | M | ✔ | 3 tests + Semgrep |
| 07 | Request size limit, race-safe capacity | M | ✔ | 2 tests |
| 08 | Generic errors | M | ✔ | 1 test + ZAP |
| 09 | Secrets only from environment, fail-secure | M | ✔ | 1 test + Gitleaks |
| 10 | Tamper-evident audit logging | M | ✔ | 3 tests |
| 11 | Secure admin-assisted recovery | M | ✔ | 2 tests |
| 12 | CSRF protection | M | ✔ | 2 tests |
| 13 | Security headers, banner hidden | S | ✔ | 2 tests + ZAP |
| 14 | Supply-chain controls in CI | M | ✔ | pipeline |
| 15 | Data minimisation, synthetic data | M | ✔ | schema review |
| 16 | MFA for privileged users | S | Design | – |
| 17 | Backup and recovery | S | Partial | procedure |

Every requirement records its justification, related asset and threat, acceptance criteria and verification method, and is traced to code and tests in the matrix in `docs/02_security_requirements.md` §6.

## 6. Threat-model summary
**Method:** STRIDE per DFD element, combined with misuse cases. Risk is likelihood × impact on a 3×3 scale. The register (`docs/04_threat_model.md`) contains 20 project-specific threats. Each has an attack scenario that refers to real routes and data stores of CRS, not to generic OWASP categories.

The highest-risk threats before mitigation were:
* **T-01 credential stuffing** on `/login` (9)
* **T-04 IDOR** on `POST /enrollments/<id>/drop` (9)
* T-05 vertical escalation, T-06 cross-course grading, T-07 session hijacking, T-08 SQL injection, T-09 XSS, T-13 secret leakage, T-14 audit tampering, T-17 CSRF, T-18 malicious dependency, T-19 CI compromise and T-20 admin compromise (6 each)

**Evolution:** the model went through seven versions. Each change in the system triggered a review, as section 6.3 requires:
* a new data store (the audit log) added T-14 and T-15;
* the authorization review of the prototype raised T-04 and confirmed FIND-001;
* the new CSV export flow added T-10;
* Gunicorn and Docker added T-11, T-12 and DEP-002;
* GitHub Actions added T-18 and T-19;
* the recovery design added T-16.

After mitigation, no threat remains High. Six Medium residual risks remain (§14).

## 7. Implemented security controls
**Authentication.** Argon2id (`argon2-cffi`, m=19 MiB, t=2, p=1, the OWASP baseline), with transparent rehash when parameters change. Password policy follows NIST SP 800-63B: 12–128 characters, a common-password blocklist, and no username inside the password. An account locks for 15 minutes after 5 consecutive failures. Each IP is limited to 30 failed attempts per 15 minutes, which returns HTTP 429. For unknown, inactive and locked accounts the login still runs a dummy Argon2 verification and returns one generic message, so timing and content cannot reveal whether a username exists.

**Session management.** A 256-bit token from `secrets` is stored in a signed cookie, and the server stores only its SHA-256. A new token is issued at every login (no fixation). Sessions have a 15-minute idle timeout and an 8-hour absolute limit. They are revoked at logout, password change (all devices), admin reset and deactivation. The cookie is `HttpOnly`, `Secure` in production, and `SameSite=Strict`.

**Authorization.** Every view must declare `@public` or `@roles(...)`; undeclared endpoints are refused with 403. Object rules live in `authz.can_drop_enrollment`, `can_grade_enrollment` and `can_view_roster`. Objects owned by others return 404, the same as missing ones. Separation of duties: administrators cannot enroll or grade, and teachers cannot create courses.

**Input and output handling.** Regular-expression allowlists cover usernames, names, course codes, titles, capacity, grades and roles. Route IDs are typed as `int`. All SQL is parameterized. Jinja2 escapes all output. The CSP allows no inline script and the UI uses no JavaScript at all. CSV cells are neutralised against formula injection. Request bodies are limited to 16 KiB and Gunicorn limits headers. Enrollment uses `BEGIN IMMEDIATE`, so concurrent requests cannot exceed capacity.

**CSRF.** A per-session synchroniser token is compared in constant time on every non-safe method. `SameSite=Strict` adds a second layer, and all state changes are POST-only.

**Error handling and logging.** Every error page is generic and shows only a request id. Nineteen event types are recorded in the HMAC-SHA256 hash-chained audit log, and `/admin/audit` verifies the chain. Passwords, tokens and hashes are filtered out of log details.

**Secrets.** Secrets come only from environment variables. Production refuses to start without them. Development, test and CI generate separate random values. `.env` is git-ignored and Docker-ignored, and Gitleaks scans the full history.

**Platform.** The container runs as a non-root user and works with a read-only root filesystem. Response headers include HSTS (production), X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy, COOP and no-store. The server banner is hidden.

## 8. Security-testing methodology
Testing combined automated and manual techniques (docs/05 §1).

* **Automated, every push:** 65 pytest tests (14 authentication, 24 authorization, 15 input and error handling, 7 functional, 5 property-based/fuzz). Also Bandit and Semgrep (five custom project rules plus the community Python and Flask rulesets), Gitleaks on the full history, pip-audit, the CycloneDX SBOM, Trivy on the image and Dockerfile, and an OWASP ZAP baseline against the running container.
* **Fuzzing:** Hypothesis generates arbitrary Unicode for every validator, for the CSV encoder and for the `/login` endpoint. The properties are "never accept outside the allowlist", "never emit a formula prefix" and "never return 5xx".
* **Manual:** a route-by-route code review against the authorization matrix and an 8-point checklist; ten manual test cases (MT-01…MT-10) covering IDOR, escalation, session replay, CSRF, enumeration, error disclosure, headers, CSV export and log tampering; and reproduction scripts for selected findings.

Ethics: only local or CI-ephemeral instances with synthetic accounts were tested.

**The complete catalogue of every security test follows in §8.A**: 65 automated tests (ST-01 to ST-65), 10 scanning tools (SC-01 to SC-10) and 11 manual tests (MT-01 to MT-11). For each test it gives what the test proves, the requirement and threat it covers, and the result.

## 9. Vulnerabilities identified
| ID | Title | Source | Severity | Classification |
|---|---|---|---|---|
| FIND-001 | IDOR on enrollment drop (seeded in prototype) | Code review + negative test | **High** | Confirmed → fixed |
| FIND-002 | CSV formula injection in export | Design review | Low | Mitigated risk |
| FIND-003 | Exception silently swallowed in error handler | Bandit B110 + Semgrep | Low | Confirmed → fixed |
| FIND-004 | Server software banner disclosure | Manual DAST | Low | Confirmed → fixed |
| FIND-005 | Unbounded `login_attempts` growth | Code review | Low–Med | Deferred (v1.1) |
| FIND-006 | Lockout abusable for targeted DoS | Threat model | Medium | Accepted risk |
| FIND-007 | Audit-log tail truncation undetected | Design review | Medium | Deferred |
| FIND-008 | SCA: no known vulnerable dependencies | pip-audit | – | Informational |
| FIND-009 | No MFA for privileged accounts | Requirements | Medium | Deferred |
| FIND-010 | 23 HIGH CVEs in container base image and bundled installer libraries | **Trivy in CI** | High | Confirmed → fixed |
| FIND-011 | Semgrep `nan-injection` on CSRF token check | Semgrep in CI | – | False positive |

The CI pipeline itself found FIND-010 and FIND-011 on its first run, which shows the automated gates working. ZAP reported 0 FAIL and 4 informational warnings (docs/05). Note on honesty: FIND-001 was deliberately placed in the first prototype to demonstrate the full remediation workflow (section 10.3), and it is labelled as such in the register.

## 10. Remediation performed
**FIND-001 (IDOR) — full section 10.3 evidence**
1. *Existence:* commit `abf1452`. `scripts/repro_find001.py` prints `VULNERABLE (IDOR)` (attacker gets HTTP 302 and the victim's enrollment is deleted). Two negative tests fail (`evidence/FIND-001-*-before*`).
2. *Root cause:* only function-level (role) authorization; no object-level ownership policy.
3. *Fix* (commit `042a0a8`): `can_drop_enrollment()` requires that the student owns the enrollment and that it is not graded. Others get a 404. Ownership is repeated in the SQL `WHERE` clause, and the denial is audited.
4. *Proof:* the reproduction script prints `NOT VULNERABLE` (HTTP 404, record still exists), and 24/24 authorization tests pass.
5. *Regression tests:* `test_student_cannot_drop_another_students_enrollment` and `test_cannot_drop_after_grade` run on every push.
6. *Remaining risk:* Low. The pattern (`can_*` + checklist + CODEOWNERS) reduces the chance of the same mistake in new routes.

**FIND-003:** commit `9aa3626` logs the failure at WARNING with the request id. Bandit reports "No issues identified" and Semgrep 0 findings (`evidence/FIND-003-*-after.txt`). Both tools block in CI.

**FIND-004:** commit `59f3dbb` adds `gunicorn.conf.py`, which hides the banner and adds request limits. The header changed from `Server: gunicorn` to `Server: undisclosed`, and a regression test was added.

**FIND-010:** the first CI run was blocked by Trivy (23 HIGH findings, all with fixes available). Commit `14f561f` applies Debian security updates at build time and removes pip, setuptools and wheel from the runtime image. The next run reported `Total: 0 (HIGH: 0, CRITICAL: 0)`. The blocking Trivy job and Dependabot's docker updates prevent recurrence.

**FIND-011:** Semgrep's `nan-injection` rule matched `bool(sent)` in the CSRF check. Manual analysis showed it cannot be exploited, because a string's truthiness is not a numeric cast and the token still has to match the secret. It is classified as a false positive. The line was rewritten as an explicit emptiness check instead of being suppressed.

**FIND-002:** `csv_safe()` was applied to every exported cell before the first release. A unit test and a Hypothesis property test cover it.

## 11. Supply-chain assessment
CRS has **3 direct** and **9 transitive** runtime dependencies, all from PyPI, all with permissive licenses (MIT, BSD-3-Clause, MIT-0). They are locked to exact versions with SHA-256 hashes and installed with `--require-hashes` in both CI and Docker. A CycloneDX 1.6 SBOM (`sbom.cdx.json`) is committed and regenerated on every pipeline run and release. pip-audit on 18 December 2026 found no known vulnerabilities.

Documented decisions (docs/07 §4):
* **DEP-001**, removal/avoidance: no Flask-Login, Flask-WTF or Flask-Limiter. This means a smaller attack surface, and server-side revocation was needed anyway. The trade-off is custom logic, compensated by 30+ tests. No custom cryptography.
* **DEP-002**, immediate upgrade with a version floor: `gunicorn>=23.0.0`, because of the request-smuggling CVEs CVE-2024-1135 and CVE-2024-6827. These are reachable in CRS, which runs behind a reverse proxy. The fix is available and compatible.
* **DEP-003**, time-boxed deferral: unfixed base-image OS CVEs are deferred (at most 30 days, each with an expiry in `.trivyignore`). Fixable HIGH/CRITICAL findings block the pipeline.
* **DEP-004**, controlled third-party actions: actions are pinned by commit SHA, scanners run from version-pinned images, and wrapper actions are avoided.

Dependabot watches pip, actions and Docker weekly, with triage SLAs of 48 h (Critical) and 7 days (High).

## 12. CI/CD security controls
The `security-ci` workflow (docs/08) has seven jobs covering all ten stages listed in section 12: build, tests, security and negative tests, SAST, secret scanning, SCA, SBOM, container and IaC scanning, packaging, and release checks.

* **Least privilege:** the default token is read-only. Only the release job may write, and it uses short-lived OIDC tokens rather than stored secrets.
* **Untrusted input:** the trigger is `pull_request`, never `pull_request_target`, so fork PRs get no secrets. No event data is interpolated into shell commands.
* **Third-party code:** SHA-pinned actions.
* **Blocking:** every job fails the pipeline on critical findings.
* **Evidence:** reports are kept for 90 days as artifacts.
* **Reproducibility:** builds are reproducible through hash locks and pinned tools.
* **Release protection:** only `v*` tags release, after all checks pass and a reviewer approves the protected `production` environment. Releases carry `SHA256SUMS` and signed SLSA build provenance.

Branch protection, CODEOWNERS review and GitHub secret-scanning push protection complete the controls. A reproducible manual deployment procedure with container hardening flags (`--read-only`, `--cap-drop ALL`, `no-new-privileges`) and a backup/restore procedure are documented.

## 13. Unresolved findings
| ID | Plan | Deadline / trigger |
|---|---|---|
| FIND-005 | Scheduled cleanup of `login_attempts` older than 90 days | v1.1 / before production |
| FIND-007 | Ship the latest `entry_hash` to external append-only storage hourly | v1.1 |
| FIND-009 | Implement TOTP MFA as designed in docs/03 §5.3 | before admin use with real data |
| FIND-006 | Accepted; review if lockout abuse appears in the audit log | ongoing monitoring |

## 14. Residual risks
| ID | Risk | Level | Reason accepted for the pilot |
|---|---|---|---|
| R-01 | Logic errors in new routes (missing `can_*` check) | Low | Deny-by-default gate, Semgrep rule, PR checklist |
| R-02 | Admin account takeover through phishing (no MFA) | **Medium** | Few admin accounts, lockout, full audit trail; MFA planned |
| R-03 | Targeted lockout DoS; distributed brute force | Medium | Temporary, logged, admin can reset |
| R-04 | Audit-log tail truncation by a DB-level insider | Medium | Requires host access; external anchoring planned |
| R-05 | No global rate limit on authenticated routes; table growth | Medium | Authenticated users are known; proxy rate limiting recommended |
| R-06 | Zero-day in a dependency or base image | Medium | Minimal dependencies, weekly updates, SLA |
| R-07 | Custom session/CSRF code (DEP-001) contains an undiscovered bug | Low | Extensive tests; external review recommended |
| R-08 | Host compromise exposes environment secrets | Low (out of scope) | Platform responsibility |

## 15. Release recommendation
**Conditional GO** for a limited pilot. Conditions:
1. Deploy only behind HTTPS with `APP_ENV=production`, strong random secrets in a secret store, and `TRUSTED_PROXY_COUNT` set correctly.
2. Enable branch protection, the protected `production` environment, Dependabot alerts and secret-scanning push protection.
3. A green `security-ci` run on the release tag, with reports archived.
4. Admin accounts limited to named staff with strong unique passwords until **MFA (FIND-009)** ships. FIND-009 and FIND-007 are mandatory before processing real student data at scale.
5. Daily backups with a tested restore.

**NO-GO** for full production with real personal data until R-02 and R-04 are reduced.

## 16. Lessons learned
* **Role checks are not authorization.** FIND-001 passed every role-based test yet let any student delete any enrollment. Object-level policy has to be designed as its own layer, and only negative tests written from the attacker's point of view caught it.
* **Deny by default pays off immediately.** One central gate made it impossible to ship an endpoint without an explicit access rule, and it was easy to test.
* **The pipeline earns its place on the first run.** Trivy blocked the very first CI run with 23 fixable HIGH CVEs in the base image (FIND-010), which local testing could not have shown.
* **Tools and humans find different things.** SAST found the silent exception (FIND-003), and also a false positive (FIND-011) that needed human analysis. A simple manual header check found the Gunicorn banner, which Flask's own header code could not remove (FIND-004). The design review found the CSV issue. No single technique would have found all of them.
* **Supply-chain security is mostly about decisions.** pip-audit was clean, yet the useful work was in the choices: version floors, fewer dependencies, and pinning actions by SHA.
* **Honest limitations are part of assurance.** Recording deferred and accepted risks with owners and deadlines gives a decision-maker more than a "zero findings" claim.
* **AI-assisted development needs verification.** Generated code was tested, scanned and reviewed like any other third-party code (`docs/09_ai_disclosure.md`).

## 17. Individual contributions
Individual project: Abdennour Zakaria Cherifi held all roles (coordinator, requirements analyst, threat-modelling lead, secure-development lead, testing lead, DevSecOps/supply-chain lead, documentation lead). Evidence is in the commit history, the findings register and `docs/10_individual_contribution_reflection.md`. Generative AI was used substantially for drafting code and documents. It is disclosed with the tool, purpose, interaction summary, incorporated material and verification performed in `docs/09_ai_disclosure.md`.

---
### Appendices (in repository)
A — Security requirements and traceability (`docs/02`) · B — Architecture diagrams (`docs/03`) · C — Threat register (`docs/04`) · D — Testing portfolio and findings (`docs/05`) · E — Evidence files (`evidence/`) · F — SBOM (`sbom.cdx.json`) · G — Supply chain (`docs/07`) · H — CI/CD and deployment (`docs/08`) · I — CI artifacts (GitHub Actions run) · J — AI disclosure (`docs/09`)
