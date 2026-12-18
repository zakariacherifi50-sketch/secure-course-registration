# Deliverable 3a — Secure Architecture and Design

The diagrams use Mermaid, which GitHub renders automatically.

## 1. System context
```mermaid
flowchart LR
  S[Student] -->|HTTPS| CRS
  T[Teacher] -->|HTTPS| CRS
  A[Administrator] -->|HTTPS| CRS
  CRS[(Secure Course Registration System)]
  CRS -.->|CSV export file| A
  DEV[Developer] -->|git push / PR| GH[GitHub repo + Actions]
  GH -->|tested, scanned image + SBOM| CRS
  PYPI[PyPI] -->|hash-pinned packages| GH
```

## 2. Container / component diagram
```mermaid
flowchart TB
  subgraph Browser["Browser (untrusted)"]
    UI[HTML forms, no JavaScript]
  end
  subgraph Container["Docker container, non-root user crs (trusted)"]
    GU[Gunicorn WSGI server<br/>header limits, banner hidden]
    subgraph Flask["Flask app"]
      GATE[authz.enforce_access<br/>session + CSRF + role gate]
      AUTH[auth.py<br/>login, lockout, password]
      MAIN[routes.py<br/>student + teacher]
      ADM[admin.py<br/>users, courses, export, audit]
      VAL[validation.py allowlists]
      AUD[audit.py HMAC chain]
      PW[passwords.py Argon2id]
    end
    DB[(SQLite /data/crs.sqlite3)]
  end
  ENV[[Environment secrets<br/>SECRET_KEY, AUDIT_HMAC_KEY]]
  UI -->|HTTPS via TLS reverse proxy| GU --> GATE
  GATE --> AUTH & MAIN & ADM
  AUTH --> PW
  MAIN & ADM --> VAL
  AUTH & MAIN & ADM --> AUD
  AUTH & MAIN & ADM & AUD -->|parameterized SQL| DB
  ENV -.-> Flask
```

## 3. Data-flow diagram with trust boundaries
```mermaid
flowchart LR
  subgraph TB1["TB-1 Internet / user device (untrusted)"]
    U((User browser))
  end
  subgraph TB2["TB-2 Application container (trusted)"]
    P1[1. Gate: session, CSRF, role]
    P2[2. Business logic + object checks]
    P3[3. Audit logger]
  end
  subgraph TB3["TB-3 Data store"]
    D1[(users / sessions)]
    D2[(courses / enrollments)]
    D3[(audit_log)]
    D4[(login_attempts)]
  end
  subgraph TB4["TB-4 CI/CD (GitHub)"]
    CI[Pipeline]
  end
  U -- "DF1: credentials, form data, cookie" --> P1
  P1 -- "DF2: validated request + user" --> P2
  P1 -- "DF3: session lookup (token hash)" --> D1
  P2 -- "DF4: SQL params" --> D2
  P2 -- "DF5: events" --> P3 -- "DF6: chained entry" --> D3
  P1 -- "DF7: login attempt" --> D4
  P2 -- "DF8: HTML / CSV response" --> U
  CI -- "DF9: image + SBOM" --> TB2
```
**Entry points:** `/login` (public), `/health` (public), every authenticated route, the CSV export, and the build pipeline (pull requests).
**Privileged operations:** user creation, password reset, deactivation, course creation, grade change, data export, audit view.
**External dependencies:** PyPI packages (12, see SBOM), Docker base image `python:3.13-slim-bookworm`, GitHub Actions (pinned by commit SHA).
**Security assumptions:** TLS is terminated by a reverse proxy in front of the container (cookie `Secure` + HSTS are on in production). The host and Docker daemon are trusted. Secrets are injected by the deployment platform. A single application instance runs, because SQLite does not suit multi-node scaling.

## 4. Deployment architecture
```mermaid
flowchart LR
  I((Internet)) -->|443 TLS| RP[Reverse proxy<br/>nginx / Caddy, TLS 1.2+]
  RP -->|8000 private network| C[crs container<br/>non-root, read-only code]
  C --> V[(Volume /data<br/>SQLite, owner crs)]
  S[[Platform secret store]] -.env.-> C
  B[(Backup storage)] <-.daily backup.- V
```

## 5. Authentication flow
```mermaid
sequenceDiagram
  participant B as Browser
  participant G as Gate
  participant A as auth.login
  participant D as DB
  B->>A: POST /login (username, password, csrf_token)
  G->>G: verify CSRF (constant-time)
  A->>D: count failed attempts from IP (15 min)
  alt IP over limit
    A-->>B: 429 + audit auth.login_rate_limited
  end
  A->>D: SELECT user (parameterized)
  alt unknown / inactive / locked
    A->>A: verify against DUMMY_HASH (equal timing)
  else
    A->>A: Argon2id verify
  end
  alt failure
    A->>D: failed_logins++, lock at 5
    A-->>B: 401 generic message + audit auth.login_failed
  else success
    A->>D: reset counters, rehash if parameters changed
    A->>D: INSERT session (SHA-256(token), expires)
    A-->>B: Set-Cookie (HttpOnly, Secure, SameSite=Strict), new CSRF token
  end
```
### 5.3 MFA design (REQ-SEC-16, not implemented)
Planned: TOTP (RFC 6238) for administrators and teachers using the `pyotp` library. A secret per user is stored encrypted with a key from the environment. Enrollment uses a QR code and confirmation with one code. 10 single-use recovery codes are stored as Argon2id hashes. Login becomes two steps: the session is created in a `pending_mfa` state, and only the TOTP route is allowed until verified. Rate limiting applies to code attempts. Recorded as residual risk R-02.

## 6. Authorization model
Role-based access control with an object-level policy layer. Every view must carry `@public` or `@roles(...)`. `enforce_access()` denies undeclared endpoints (deny by default / complete mediation). Object checks are centralised in `authz.can_*`. Requests for objects that don't exist and for objects belonging to someone else both return **404**, so IDs of other users' objects cannot be discovered.

| Operation | Student | Teacher | Admin | Object rule |
|---|---|---|---|---|
| Browse courses / enroll | ✔ | ✘ | ✘ | capacity, no duplicates |
| Drop enrollment | ✔ | ✘ | ✘ | own enrollment and not yet graded |
| View own grades | ✔ | ✘ | ✘ | own only |
| View roster / set grade | ✘ | ✔ | ✘ | course taught by this teacher |
| Manage users / courses | ✘ | ✘ | ✔ | cannot deactivate self |
| Export / audit | ✘ | ✘ | ✔ | logged |
| Change own password | ✔ | ✔ | ✔ | current password required |

## 7. Data storage and protection
* Passwords: Argon2id. Session tokens: only SHA-256 stored. No other secrets in the database.
* Audit log: HMAC-SHA256 chain. The key is outside the database, so someone with database access alone cannot forge entries.
* Data at rest: the SQLite file is on a volume owned by the non-root user. Disk encryption is provided by the host/cloud volume (assumption). No data of special category is stored (REQ-SEC-15).
* Data in transit: HTTPS at the reverse proxy, HSTS, `Secure` cookies.

## 8. Logging and monitoring
`audit.log_event()` → `audit_log` table (hash chain) + application log on stdout (collected by the container platform). Events are listed in REQ-SEC-10. Every request gets a `request_id`, shown on error pages, so a user report can be matched to a log entry. Admins can verify the chain in `/admin/audit`. Retention: 1 year for the audit log, 90 days for `login_attempts` (cleanup is planned, see R-05). Only admins can access the log.

## 9. CI/CD and release flow
See docs/08. Summary: push or PR → test, SAST, secret scan, SCA + SBOM, container build + Trivy, DAST (ZAP) → on tag `v*` and after approval of the protected `production` environment: packaged source, SBOM, SHA256SUMS, signed build provenance, GitHub Release.

## 10. Security design principles → decisions
| Principle | Where it shaped the design |
|---|---|
| Least privilege | Non-root container user; read-only `GITHUB_TOKEN` by default; release job alone gets `contents: write`; teachers see only their courses |
| Deny by default | Undeclared endpoints get 403 (`test_undeclared_endpoint_is_denied_by_default`) |
| Defence in depth | CSRF token **and** SameSite=Strict; validation **and** escaping **and** CSP; role gate **and** object checks; ownership in the SQL `DELETE ... AND student_id = ?` as well |
| Secure defaults | `APP_ENV` defaults to production (Secure cookies, secrets required) |
| Separation of duties | Admin cannot grade or enroll; teacher cannot create courses |
| Complete mediation | Gate runs for every request; session re-checked in the DB on every request (deactivation takes effect immediately) |
| Minimal attack surface | No file upload, no JavaScript, no REST write API, no debug mode, only 3 runtime direct dependencies |
| Fail secure | Missing secrets → refuse to start; any exception → generic 500; CSRF failure → 400 |
| Data minimisation | REQ-SEC-15 |
| Centralised enforcement | `authz.py` (access), `validation.py` (input), `audit.py` (logging) |
| Isolation | App in a container, DB on its own volume, CI jobs isolated, PRs get no secrets |
| No security through obscurity | Security relies on keys and checks. Hiding the banner (FIND-004) only reduces fingerprinting and is not counted as a control |

## 11. Major security controls
| Control | Threat / requirement | Enforced in | Why this choice | Assumptions | Limitations | Residual risk |
|---|---|---|---|---|---|---|
| Central gate + `@roles` + `can_*` | T-04/05/06, REQ-03 | `authz.py` | One place to review; deny by default catches forgotten routes | Every new object type gets a `can_*` rule | Developer must call the `can_*` check in new routes (Semgrep rule + PR checklist help) | Low |
| Argon2id | T-03, REQ-01 | `passwords.py` | OWASP first choice, memory-hard | Server has 19 MiB per hash | Offline cracking of weak but policy-compliant passwords is still possible | Low |
| Lockout + IP limit | T-01/02, REQ-02 | `auth.py` | No extra dependency; stored in DB, so it works across workers | `remote_addr` is the real client (ProxyFix needed behind a proxy) | Attacker can lock a victim out for 15 min (DoS on one account); distributed attacks across many IPs | Medium (R-03) |
| Server-side sessions | T-07, REQ-04 | `authz.py` | Real revocation, unlike pure signed cookies | Token is only sent over TLS | XSS could still act inside a session (CSP reduces this) | Low |
| CSRF token + SameSite | T-17, REQ-12 | `authz.py` | Standard synchroniser pattern | Browsers support SameSite | – | Low |
| Allowlist validation + escaping + CSP | T-08/09, REQ-05/06 | `validation.py`, Jinja2, headers | Positive validation is stronger than blocklists | Templates never use `|safe` (Semgrep) | Names with unusual characters are rejected (usability) | Low |
| HMAC audit chain | T-14/15, REQ-10 | `audit.py` | Detects modification without external services | HMAC key not stored in the DB | Deleting the **last** entries is detected only if the last hash is recorded elsewhere (truncation) | Medium (R-04) |
| Secrets from environment, fail-secure start | T-13, REQ-09 | `__init__.py` | 12-factor; nothing in git | Platform protects env vars | Env vars can be read by root on the host | Low |
| Hash-locked deps, SCA, SBOM, pinned actions | T-18/19, REQ-14 | CI | Detects known vulns and tampering | Advisory databases are up to date | Zero-day in a dependency | Medium (R-06) |
