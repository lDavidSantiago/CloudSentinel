# Tasks: account-scanner (MVP, issue #1)

- [x] 1. Shared code in `lambdas/shared/guardian_shared/`
  - [x] 1.1 `findings.py`: types, `make_finding()`, `utc_now()` with `Z` (Req 1.5)
  - [x] 1.2 `store.py`: `upsert_finding()` with `UpdateItem` only (Req 3)
- [x] 2. Check `sg_open_ssh` in `lambdas/scan/checks.py`
  - [x] 2.1 `open_to_internet()`: port 22, ranges, protocol `-1`, `0.0.0.0/0` and `::/0` (Req 1.1â€“1.3, 1.6)
  - [x] 2.2 `is_honeypot()` and skip tagged groups (Req 2)
  - [x] 2.3 `check_sg_open_ssh()` with a paginator (Req 1.4)
- [x] 3. `lambdas/scan/handler.py`
  - [x] 3.1 Function URL: secret check with `hmac.compare_digest` before scanning, 401/405/500 (Req 4)
  - [x] 3.2 Direct invoke: small dict, errors as data (Req 5)
- [x] 4. Infra in `infra/template.yaml` (moved from `infra/scan.yaml`)
  - [x] 4.1 `SharedLayer` with `BuildMethod: python3.12`
  - [x] 4.2 `ScanLogGroup` and `ScanRole` with the minimal policy (Req 6)
  - [x] 4.3 `ScanFunction` with Function URL, imports from `cloudsentinel-data`
  - [x] 4.4 `iam/scan-policy.json` identical to the template (Req 6.3)
- [x] 5. Tests in `tests/test_scan.py` with `moto` (all requirements)
- [x] 6. Validate: `cfn-lint infra/template.yaml` and `pytest`
- [ ] 7. Deploy and try against the real account (`sam build` needs Python 3.12 or Docker)

## Checks added with add-scanner-check (Requirements 7–10)
- [x] 7. `guardian_shared/prices.py` (static us-east-1 prices) and `guardian_shared/explanations.py` (default explanations).
- [x] 8. `checks.py`: `sg_open_rdp`, `s3_public`, `root_no_mfa`, `old_access_key`, `ec2_idle`, `ebs_unattached`, `eip_unused`, registered in `CHECKS`.
- [x] 9. `handler.py`: isolate failing checks, resolve open findings that disappeared (`store.resolve_finding`).
- [x] 10. `ScanRole` + `iam/scan-policy.json` with the new read actions; `security.md` lists the three unrestrictable `Get*` actions.
- [x] 11. Tests: detect / not detect per check, honeypot skip, failing check, resolve.
