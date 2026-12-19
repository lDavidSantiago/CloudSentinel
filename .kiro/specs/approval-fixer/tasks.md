# Tasks: approval-fixer

- [ ] 1. Pure validation in `lambdas/fix/validate.py`: IP rules, honeypot tag, status (Req 3)
- [ ] 2. Handler: auth, `finding_id` / `action_id` only, lookup in DynamoDB (Req 1)
- [ ] 3. Fixes and undo per type in `lambdas/fix/fixes.py` (Req 2, 4.3)
- [ ] 4. Atomic NACL rule numbers from `Counters` (Req 3.4)
- [ ] 5. Audit record and status updates (Req 4.1, 4.2)
- [ ] 6. `iam/fix-policy.json` and `infra/fix.yaml` (Req 5)
- [ ] 7. Tests in `tests/test_fix.py` with `moto`, including every rejection
- [ ] 8. Approve / Block / Undo buttons in the dashboard
