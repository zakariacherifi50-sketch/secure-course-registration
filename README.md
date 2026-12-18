# Secure Course Registration System (CRS)

Course project for **Secure Software Development** (WSB University). A Flask web application where students enroll in courses, teachers grade their own students, and administrators manage accounts. Security is engineered into every lifecycle phase.

![security-ci](../../actions/workflows/security-ci.yml/badge.svg)

| Deliverable | Location |
|---|---|
| D1 Proposal | [docs/01_proposal.md](docs/01_proposal.md) |
| D2 Security requirements | [docs/02_security_requirements.md](docs/02_security_requirements.md) |
| D3 Architecture + threat model | [docs/03_architecture.md](docs/03_architecture.md), [docs/04_threat_model.md](docs/04_threat_model.md) |
| D4 Implementation | `app/`, `tests/`, git history, this README |
| D5 Security testing portfolio | [docs/05_security_testing.md](docs/05_security_testing.md), [docs/06_security_test_catalogue.md](docs/06_security_test_catalogue.md) (every test), `evidence/` |
| D6 Supply chain + CI/CD | [docs/07_supply_chain.md](docs/07_supply_chain.md), [docs/08_cicd_deployment.md](docs/08_cicd_deployment.md), `sbom.cdx.json`, `.github/workflows/security-ci.yml` |
| D7 Final assurance report | [docs/FINAL_REPORT.md](docs/FINAL_REPORT.md) |
| AI-use disclosure | [docs/09_ai_disclosure.md](docs/09_ai_disclosure.md) |
| Individual contribution | [docs/10_individual_contribution_reflection.md](docs/10_individual_contribution_reflection.md) |

## Project layout
```
app/            Flask application (authz.py = central access gate)
tests/          65 functional, security, negative and property-based tests
scripts/        entrypoint, FIND-001 reproduction script
evidence/       before/after evidence for findings, pip-audit output
docs/           all security documentation
.github/        CI/CD pipeline, Dependabot, CODEOWNERS, PR checklist
.semgrep/       project-specific SAST rules
```

## Run locally on Windows (easiest)
1. Double-click **`1_SETUP.bat`**: it creates a virtual environment, installs the hash-verified dependencies, creates SYNTHETIC demo users (passwords saved in `DEMO_PASSWORDS.txt`) and runs the 65 tests.
2. Double-click **`2_START_DEMO.bat`**: it starts the platform and opens **http://127.0.0.1:5000**. Keep its window open while you use the platform.

## Run locally on Windows (PowerShell)
Requires Python 3.12+ and Git.
```powershell
git clone https://github.com/<your-user>/secure-course-registration.git
cd secure-course-registration
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt

# run the tests
python -m pytest -q

# run the app (development mode: random keys, non-Secure cookie for http://localhost)
$env:APP_ENV = "development"
$env:DATABASE_PATH = "instance/crs.sqlite3"
flask --app app seed-demo        # prints random passwords for SYNTHETIC demo users - copy them
flask --app app run              # open http://127.0.0.1:5000
```
Demo users: `admin1`, `teacher1`, `teacher2`, `student1`, `student2` (passwords are printed once by `seed-demo`).
If PowerShell blocks `Activate.ps1`, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

## Run with Docker (production mode)
```bash
docker build -t crs .
docker run -d -p 127.0.0.1:8000:8000 -v crs-data:/data \
  -e SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))") \
  -e AUDIT_HMAC_KEY=$(python -c "import secrets;print(secrets.token_hex(32))") crs
```
Production mode sets `Secure` cookies, so put an HTTPS reverse proxy in front (docs/08 §5).

## Local security checks
```bash
bandit -r app
semgrep --metrics=off --config .semgrep/ app
pip-audit -r requirements.txt --require-hashes --disable-pip
cyclonedx-py requirements requirements.txt --of JSON -o sbom.cdx.json
python scripts/repro_find001.py      # should print NOT VULNERABLE
```

## Ethics
Synthetic data only. Test only your own local instance. See [SECURITY.md](SECURITY.md).
