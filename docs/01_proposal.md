# Deliverable 1 — Project Proposal

**Project title:** Secure Course Registration System (CRS)
**Course:** Secure Software Development — WSB University
**Team:** Abdennour Zakaria Cherifi (student ID 59582) — individual project. All roles are held by one person: project coordinator, security-requirements analyst, threat-modelling lead, secure-development lead, security-testing lead, DevSecOps/supply-chain lead, documentation and assurance lead.

## 1. Problem statement
Universities manage course enrollment and grading for many students. Such a system holds personal data (names, usernames) and grades, whose **integrity** matters a great deal: a changed grade or a student removed from a course without permission causes real academic harm. Typical weaknesses in such systems are broken access control (a student changing another student's data), weak authentication and missing audit trails.
CRS is a small web application that offers enrollment and grading with security built in from the start.

## 2. Target users and roles
| Role | Permissions |
|---|---|
| **Student** | Browse courses, enroll (if seats are free), drop own ungraded enrollments, see own grades |
| **Teacher** | See only the courses they teach, view the roster, set grades for students in their own courses |
| **Administrator** | Create user accounts and courses, reset passwords, deactivate accounts, export enrollments, read and verify the audit log. **Cannot** enroll or grade (separation of duties) |

## 3. Scope
In scope: web interface, authentication with server-side sessions, role- and object-level authorization, enrollment with capacity control, grade submission (protected workflow), administrator account management, CSV data export, tamper-evident audit log, automated tests, CI/CD security pipeline, container deployment.
Out of scope (documented limitations): e-mail based self-service password recovery (replaced by administrator-assisted reset), MFA (documented design only, see docs/03), multi-tenant support, high availability.

## 4. Principal assets
A1 student personal data · A2 grades · A3 enrollment records · A4 credentials (password hashes) · A5 session tokens · A6 audit log · A7 application secrets (SECRET_KEY, AUDIT_HMAC_KEY) · A8 source code and build pipeline · A9 service availability.

## 5. Technology stack
Python 3.13, Flask 3.1 (Jinja2 auto-escaping), SQLite (parameterized queries), argon2-cffi (Argon2id), Gunicorn, Docker (python:3.13-slim, non-root), GitHub + GitHub Actions. Security tools: pytest + Hypothesis, Bandit, Semgrep, pip-audit, CycloneDX, Gitleaks, Trivy, OWASP ZAP, Dependabot.

## 6. Preliminary security concerns
Broken access control (IDOR, privilege escalation), credential stuffing and brute force, user enumeration, session hijacking and fixation, CSRF, injection (SQL, XSS, CSV formula), log tampering and repudiation, secret leakage, vulnerable dependencies, compromised CI pipeline or third-party actions, denial of service through large requests.

## 7. Planned deliverables
D1 proposal · D2 security requirements · D3 threat model and design review · D4 implementation + repository · D5 security testing portfolio · D6 supply-chain and CI/CD evidence · D7 final assurance report · D8 demonstration and oral defense.

## 8. Schedule (compressed individual plan)
| Phase | Activity | Evidence |
|---|---|---|
| 1 | Requirements and threat model | docs/02, docs/04 |
| 2 | Architecture and design | docs/03 |
| 3 | Implementation (auth, sessions, workflows) | app/, git history |
| 4 | Authorization review + negative tests | tests/test_authz.py |
| 5 | SAST, secrets, SCA, fuzzing, DAST, remediation | docs/05, evidence/ |
| 6 | SBOM, CI/CD pipeline, container | docs/07, docs/08, .github/ |
| 7 | Final report, release recommendation, defense | docs/FINAL_REPORT.md |
