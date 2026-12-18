# Security Policy

## Reporting a vulnerability
Do not open a public issue. Report privately via GitHub **Security → Report a vulnerability** (private advisory), or to the maintainer at abdennourzakaria.cherifi@student.wsb.edu.pl. Include steps to reproduce, affected version or commit, and impact.

Response targets: acknowledgement within 3 working days; fix for Critical within 48 h, High within 7 days, Medium within 30 days.

## Supported versions
Only the latest release tag is supported.

## Scope and ethics
This is an academic project. Test only your **own local instance** with **synthetic data**. Never test public or university systems.

## Secrets
Never commit `.env` or real keys. If a secret leaks, rotate it immediately as described in `docs/08_cicd_deployment.md` §4 and purge it from git history.
