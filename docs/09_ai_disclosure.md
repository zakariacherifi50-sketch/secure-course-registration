# Disclosure of Generative-AI Use (requirements section 18)

| Item | Disclosure |
|---|---|
| Tool | Claude (Anthropic), Opus model, used through the Claude app |
| Date | December 2026 |
| Extent | **Substantial.** The AI drafted most of the application code, tests, CI/CD workflow, Dockerfile and the documentation drafts (proposal, requirements, threat model, architecture, testing portfolio, supply-chain and CI/CD documents, final report) |
| Interaction summary | I gave the assistant the project-requirements PDF and asked it to build a complete project: a secure course-registration system in Python Flask with three roles, all security deliverables and a security CI pipeline. The assistant proposed the topic and stack, generated the code and documents, ran the tests and scanners in its own sandbox, and produced the evidence files in `evidence/` |
| Generated material incorporated | `app/`, `tests/`, `scripts/`, `.github/`, `.semgrep/`, `Dockerfile`, `gunicorn.conf.py`, `docs/*` drafts |
| Seeded vulnerability | FIND-001 (IDOR) was deliberately placed in the prototype, then detected, fixed and regression-tested, to demonstrate the section 10.3 workflow. This is stated in the findings register |
| Verification I performed | *(complete honestly before submission)* — e.g. ran `pytest` locally (65 passed), ran the app and tested each role manually, reviewed every route against the authorization matrix, checked the GitHub Actions run results, verified that the CVEs cited in DEP-002 exist and apply, checked dependency licenses, read every file so I can explain it |
| Dependencies suggested by the tool | flask, argon2-cffi, gunicorn (+ dev tools). Verified as the official PyPI projects; versions pip-audit-clean |
| Licensing / attribution | No third-party code was copied; all dependencies are MIT/BSD licensed |
| Responsibility | I take full responsibility for the correctness and security of the submitted code and can explain every component |
