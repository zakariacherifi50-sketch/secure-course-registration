## Change
<!-- What does this change and why? Link the issue / requirement (REQ-SEC-xx) / finding (FIND-xxx). -->

## Security review checklist
- [ ] Authorization enforced server-side (`@roles` / object-level `can_*` check)
- [ ] Untrusted input validated with allowlist rules (`app/validation.py`)
- [ ] Only parameterized SQL
- [ ] No secrets, tokens or personal data in code, logs or tests
- [ ] Security-relevant events logged via `audit.log_event`
- [ ] Negative tests added / updated
- [ ] Threat model updated if a trust boundary, data flow or dependency changed
