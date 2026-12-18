# Deliverable 6b — CI/CD and Deployment Security

## 1. Pipeline (`.github/workflows/security-ci.yml`)
```mermaid
flowchart LR
  P[push / PR to main] --> T[test<br/>build + 65 tests]
  P --> S[sast<br/>Bandit + Semgrep]
  P --> G[secrets<br/>Gitleaks full history]
  P --> D[sca-sbom<br/>pip-audit + CycloneDX]
  T --> C[container<br/>docker build + Trivy image/config]
  C --> Z[dast<br/>ZAP baseline]
  T & S & G & D & C & Z --> R{tag v*?}
  R -->|yes + reviewer approval| REL[release<br/>archive, SBOM, SHA256SUMS,<br/>signed provenance]
```
| # | Required stage (section 12) | Job / step |
|---|---|---|
| 1 | Build validation | `test`: hash-verified install + `compileall`; `container`: `docker build` |
| 2 | Unit and integration tests | `test`: pytest (functional workflows through the full HTTP stack) |
| 3 | Security unit and negative tests | `test`: test_auth, test_authz, test_input_and_errors, property tests |
| 4 | Static analysis | `sast` |
| 5 | Secret scanning | `secrets` |
| 6 | Dependency analysis | `sca-sbom`: pip-audit `--strict` |
| 7 | SBOM generation | `sca-sbom` + `release` |
| 8 | Container / infrastructure scanning | `container`: Trivy image + Dockerfile config |
| 9 | Packaging | `container` (image), `release` (git archive) |
| 10 | Release / deployment checks | `release` needs **all** jobs green + `production` environment approval |

## 2. Pipeline security controls
| Control | Implementation |
|---|---|
| Least-privilege permissions | Workflow default `permissions: contents: read`. Only the `release` job gets `contents: write`, `id-token: write` and `attestations: write` |
| Credential protection | `persist-credentials: false` on checkout. No long-lived secrets are used: CI keys are random per run (`openssl rand`), and the release uses short-lived OIDC tokens |
| Controlled third-party actions | Pinned by commit SHA (DEP-004); scanner images pinned by version |
| Trusted vs untrusted input | Trigger is `pull_request` (fork PRs get no secrets and a read-only token), **never** `pull_request_target`. No `${{ github.event.* }}` values are interpolated into shell commands |
| Blocking on critical findings | Every job exits non-zero on: test failure, Bandit Medium+, any Semgrep finding, any secret, any known dependency vuln, fixable HIGH/CRITICAL in the image, Dockerfile misconfiguration, ZAP FAIL |
| Evidence retention | All reports uploaded as artifacts with 90-day retention (`test-results`, `sast-reports`, `gitleaks-report`, `sca-sbom`, `trivy-reports`, `zap-report`) |
| Reproducible builds | Hash-locked deps, pinned base image tag, pinned tools. `git archive` of a tag gives the same source tarball every time |
| Protected release artifacts | `SHA256SUMS` + **signed build provenance** (`actions/attest-build-provenance`, Sigstore). Users verify with `gh attestation verify <file> -R <owner>/<repo>` |
| Controlled promotion | `release` runs only for `v*` tags, only after every job passes, and only after a required reviewer approves the `production` environment |
| Concurrency | `cancel-in-progress` avoids stale runs overwriting artifacts |

## 3. Repository protection (GitHub settings to enable)
Settings → Branches → add a rule for `main`: require a pull request before merging, require approval, require status checks `test`, `sast`, `secrets`, `sca-sbom`, `container`, `dast`, block force pushes and deletion.
Settings → Environments → `production` → Required reviewers.
Settings → Code security → Dependabot alerts **on**, Secret scanning + push protection **on**.
Settings → Actions → General → Workflow permissions: **Read repository contents**.
`CODEOWNERS` (replace `@OWNER` with your GitHub username) requires owner review of security-sensitive files.

## 4. Secrets management
| Secret | Dev | Test / CI | Production | Rotation | Revocation |
|---|---|---|---|---|---|
| `SECRET_KEY` (signs the session cookie) | random per start if unset | random per test run (`secrets.token_hex`) and per CI run | platform secret store, ≥ 32 random bytes | every 90 days or on suspicion | rotate → all cookies become invalid; server sessions can also be cleared with `DELETE FROM sessions` |
| `AUDIT_HMAC_KEY` | random per start | random per test / CI run | secret store | yearly. Record the key id and the last `entry_hash` at rotation, start a new chain segment, keep the old key (sealed) to verify old entries | only on compromise; then re-verify old entries with the archived key |
| Admin temporary passwords | shown once | – | shown once, sent through a separate channel | forced change at first login | admin reset revokes all sessions |

Secrets never appear in source, images (`.dockerignore` excludes `.env`), logs (audit filter) or test output. Gitleaks scans the full history on every push.

## 5. Secure deployment procedure (reproducible)
1. On a host with Docker, build from a signed release tag: `git checkout v1.0.0 && docker build -t crs:1.0.0 .` (or verify the released archive with `sha256sum -c SHA256SUMS` and `gh attestation verify`).
2. Create secrets: `python -c "import secrets;print(secrets.token_hex(32))"` twice and store them in the platform secret store.
3. Run:
   `docker run -d --name crs --restart unless-stopped --read-only --tmpfs /tmp -v crs-data:/data -e SECRET_KEY=... -e AUDIT_HMAC_KEY=... -e TRUSTED_PROXY_COUNT=1 -p 127.0.0.1:8000:8000 --cap-drop ALL --security-opt no-new-privileges crs:1.0.0`
4. Put a TLS reverse proxy (nginx or Caddy) in front on port 443. Forward to 127.0.0.1:8000 and set `X-Forwarded-For` / `X-Forwarded-Proto`.
5. Create the first admin: `docker exec -it crs flask --app app seed-demo` (demo only) or create one admin and change the temporary password at first login.
6. **Backup** (REQ-SEC-17): daily `sqlite3 /data/crs.sqlite3 ".backup /backup/crs-$(date +%F).sqlite3"` to separate encrypted storage, keep 30 days, test a restore monthly by starting a container on the copy and running `/admin/audit` (chain must verify).
7. Health check: `GET /health` → `{"status":"ok"}`.
