# Implementation Plan

- [x] 1. Shared security group helpers
  - [x] 1.1 Create `guardian_shared/sg_rules.py` with `SSH_PORT`, `OPEN_CIDRS`, `HONEYPOT_TAG`, `is_honeypot`, `covers_port`, `is_exact_port`.
    - _Requirements: 3.3, 4.1, 7.1_
  - [x] 1.2 Use them from `lambdas/scan/checks.py` (remove the duplicated helpers) and set `action` `manual` when an exposing rule is broader than exact TCP 22.
    - _Requirements: 4.3_

- [x] 2. Pure fix logic
  - [x] 2.1 `lambdas/fix/sg_fix.py`: `validate_request`, `ssh_exposing_rules`, `split_exact`, `manual_steps`, `saved_rule`, `to_ip_permissions` (only exact TCP 22 from an open CIDR, so a tampered row cannot open anything else), `audit_entry`.
    - _Requirements: 1.2–1.5, 3.3, 3.4, 4.1, 4.2, 5.2, 6.1_

- [x] 3. Handler
  - [x] 3.1 `lambdas/fix/handler.py`: direct invoke rejected, 401 before any read, 405, body parsing (base64, 2 KB), 400.
    - _Requirements: 1.1–1.5, 2.1–2.6_
  - [x] 3.2 Apply: `GetItem`, status check, honeypot and not-found checks, live rules, manual path, revoke by rule ID, conditional `UpdateItem` with `remediation` and `audit`.
    - _Requirements: 1.6, 1.7, 3.1–3.7, 4.1, 4.2, 6.1–6.3, 7.1, 7.3_
  - [x] 3.3 Undo: status and `remediation` check, authorize each saved rule (duplicate = restored), conditional `UpdateItem`.
    - _Requirements: 5.1–5.5, 6.1–6.3_
  - [x] 3.4 Error mapping (500 without details, logs ≤ 300 chars, JSON responses without CORS headers).
    - _Requirements: 8.1, 8.2_
  - [x] 3.5 Lock before changing AWS (`fix_lock`, 60 s), final write conditional on the lock, release on early end.
    - _Requirements: 6.2, 6.3_

- [x] 4. Infrastructure and IAM (single template)
  - [x] 4.1 `FixLogGroup`, `FixRole` (honeypot tag condition), `FixFunction` with Function URL + CORS POST, output `FixFunctionUrl` only.
    - _Requirements: 7.2, 9.1, 9.2, 9.4, 9.5_
  - [x] 4.2 `iam/fix-policy.json` identical to `FixRole`.
    - _Requirements: 9.3_

- [x] 5. Tests
  - [x] 5.1 `tests/test_fix.py`: pure, handler with moto (apply, manual, honeypot, undo, rejections, second click, scanner resolving meanwhile, stale lock, tampered rule), IAM.
    - _Requirements: 1.*–9.*_
  - [x] 5.2 Adapt `tests/test_scan.py` to the shared helpers and the `manual` action (with 1.2).
    - _Requirements: 4.3_
  - [x] 5.3 `pytest`, `cfn-lint infra/template.yaml`, `sam validate --lint`. (`sam build` before deploy.)

- [x] 6. Docs
  - [x] 6.1 README: `approval-fixer` was already listed.
  - [x] 6.2 `structure.md`: mention `guardian_shared/sg_rules.py`.

- [x] 7. Dashboard
  - [x] 7.1 `VITE_FIX_URL` in `config.ts` and `.env.example`; `runFix` in `lib/api.ts`.
  - [x] 7.2 `fixOperation` in `lib/findings.ts` with a `node --test` case; `FixControls` (confirm, Close SSH / Undo fix, manual steps) in `findings-panel.tsx`.
    - _Requirements: 10.*_

- [ ] 8. Deploy: `sam build && sam deploy`, set `VITE_FIX_URL` to the `FixFunctionUrl` output, try close + undo on a test security group.
