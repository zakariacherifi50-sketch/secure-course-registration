# Deliverable 6a — Software Supply-Chain Management

## 1. Dependency manifests
| File | Purpose |
|---|---|
| `requirements.in` | Direct runtime dependencies (human-edited) |
| `requirements.txt` | **Lockfile**: every direct and transitive package pinned to an exact version **with SHA-256 hashes** (pip-compile). Installed with `pip install --require-hashes` in CI and Docker, so a tampered or substituted package fails to install |
| `requirements-dev.in` / `requirements-dev.txt` | Test and security tooling, locked with hashes, constrained to the runtime versions |
| `sbom.cdx.json` | CycloneDX 1.6 SBOM of the runtime dependencies (regenerated in CI on every run and attached to releases) |

## 2. Dependency inventory (runtime)
| Package | Version | Direct / transitive | Pulled in by | License |
|---|---|---|---|---|
| flask | 3.1.3 | **direct** | requirements.in | BSD-3-Clause |
| argon2-cffi | 25.1.0 | **direct** | requirements.in | MIT |
| gunicorn | 27.0.1 | **direct** | requirements.in | MIT |
| werkzeug | 3.1.9 | transitive | flask | BSD-3-Clause |
| jinja2 | 3.1.6 | transitive | flask | BSD-3-Clause |
| markupsafe | 3.0.4 | transitive | jinja2, werkzeug | BSD-3-Clause |
| itsdangerous | 2.2.0 | transitive | flask | BSD-3-Clause |
| click | 8.5.1 | transitive | flask | BSD-3-Clause |
| blinker | 1.9.0 | transitive | flask | MIT |
| argon2-cffi-bindings | 26.2.0 | transitive | argon2-cffi | MIT |
| cffi | 2.1.1 | transitive | argon2-cffi-bindings | MIT-0 |
| pycparser | 3.12 | transitive | cffi | BSD-3-Clause |

3 direct, 9 transitive, 12 in total. **License review:** all permissive (MIT / BSD / MIT-0), compatible with academic and commercial use. No copyleft licenses.
**Source review:** all packages come from PyPI. Each is the official package of an established project (Pallets for Flask/Werkzeug/Jinja2, Hynek Schlawack for argon2-cffi, the Gunicorn project). Names were checked against typosquatting before adding them.

## 3. Software composition analysis
* Tool: `pip-audit` (PyPI / OSV advisory data) on the hash-locked `requirements.txt`.
* Result 2026-12-18: **No known vulnerabilities found** (`evidence/pip-audit.txt`, `evidence/pip-audit.json`).
* In CI: `pip-audit --strict` blocks the pipeline when any known vulnerability appears.
* Container OS packages: Trivy image scan, blocking on **fixable** HIGH/CRITICAL (see DEP-003).

## 4. Dependency-risk decisions
### DEP-001 — Removal / avoidance of unnecessary dependencies
**Decision:** do **not** add Flask-Login, Flask-WTF and Flask-Limiter. Sessions, CSRF and login throttling are implemented in ≈150 lines in `authz.py` and `auth.py`, using only the standard library (`secrets`, `hmac`, `hashlib`).
**Justification:** each extension adds code paths and transitive packages (Flask-Limiter alone pulls in `limits`, `rich`, `ordered-set` and others) for features the app uses in a very narrow way. Those features also needed **server-side** revocation, which Flask-Login's default cookie sessions don't provide.
**Risk taken:** custom security logic could contain bugs. **Compensation:** 30+ targeted tests (sessions, CSRF, lockout, fixation, timeout) and CODEOWNERS review of `authz.py` / `auth.py`. **No cryptographic primitives are self-implemented** (requirement §8.2).

### DEP-002 — Version floor for Gunicorn (immediate upgrade policy)
**Decision:** `gunicorn>=23.0.0` in `requirements.in` (locked at 27.0.1).
**Justification:**
* *Exploitability:* Gunicorn versions before 22.0.0 (CVE-2024-1135) and before 23.0.0 (CVE-2024-6827) handled `Transfer-Encoding` incorrectly, which allows **HTTP request smuggling** behind a reverse proxy.
* *Reachability:* reachable, because CRS is deployed behind a reverse proxy (docs/03 §4), the exact setup where smuggling applies.
* *Business impact:* smuggling could bypass the proxy's controls or poison responses for other users.
* *Compatibility:* no API change for our use (`gunicorn app:create_app()`); all 65 tests pass.
* *Fix available:* yes, so the floor makes it impossible for a future re-lock or Dependabot downgrade to select a vulnerable version.

### DEP-003 — Container base-image findings: fix-first, time-boxed deferral
**Decision:** Trivy blocks the pipeline only on HIGH/CRITICAL findings **that have a fix** (`--ignore-unfixed`). Unfixed Debian package CVEs in `python:3.13-slim-bookworm` are **deferred**: Dependabot (docker ecosystem) rebuilds onto patched base images weekly. Any explicit exception goes in `.trivyignore` with a reference, reason and **expiry date** (at most 30 days).
**Justification:** most unfixed OS CVEs in slim images affect binaries the app never runs (reachability), and no fix exists to apply. Blocking on them would stop all releases without reducing risk. Fixable ones are always applied.

**Applied in practice (FIND-010):** the first CI run found 18 fixable HIGH OS CVEs plus 5 in installer-bundled Python libraries. Under this policy they were fixed immediately (security upgrade at build time, installer removed from the runtime image), not deferred. The `.trivyignore` file is still empty.

### DEP-004 — Controlled use of third-party CI actions and tools
**Decision:** every GitHub Action is pinned to a full **commit SHA** (with the version in a comment), not a mutable tag. Scanner tools run from version-pinned container images (`zricethezav/gitleaks:v8.18.4`, `aquasec/trivy:0.58.1`, `ghcr.io/zaproxy/zaproxy:2.15.0`). Wrapper actions such as `trivy-action` are not used.
**Justification:** mutable tags of popular actions have been hijacked in real supply-chain attacks, so pinning by SHA ensures the code that runs is the code that was reviewed. Dependabot (github-actions ecosystem) proposes SHA updates as reviewable PRs.
**Limitation:** Docker images are pinned by tag, not digest. Digest pinning is a planned improvement.

## 5. Ongoing monitoring and update process
1. **Dependabot** (`.github/dependabot.yml`) checks pip, GitHub Actions and Docker weekly and opens PRs.
2. Each PR runs the full security pipeline (tests, SCA, SBOM, Trivy, DAST) before review.
3. Updates are reviewed for changelog and security notes, license changes and new transitive packages. The lockfile is regenerated with `pip-compile --generate-hashes`.
4. Triage SLA for new advisories: Critical 48 h, High 7 days, Medium 30 days, Low at the next release. Each decision is recorded in this file (DEP-xxx).
5. GitHub Dependabot alerts and secret-scanning push protection should be turned on in the repository settings (docs/08 §3).
