# Implementation Plan

- [x] 1. Shared pure logic in `guardian_shared` (SharedLayer)
  - [x] 1.1 Add `STATUSES` and `ACTIVE_STATUSES` to `guardian_shared/findings.py`.
    - _Requirements: 1.1, 1.4_
  - [x] 1.2 Create `guardian_shared/score.py` with `SEVERITY_POINTS`, `compute_score`, `sort_findings`, `compute_stats`.
    - _Requirements: 1.1–1.6, 2.2, 4.1, 4.2_
  - [x] 1.3 Create `guardian_shared/http.py` with `is_function_url`, `http_method`, `authorized`, `to_json_safe`, `http_response`, `log`; use it from `scan` too (removes the duplicated secret check and the CORS headers in code).
    - _Requirements: 2.4, 2.5, 3.2, 3.3, 5.1, 6.5_
  - [x] 1.4 Create `lambdas/findings/agent_view.py` with `validate_args`, `matches`, `trim`.
    - _Requirements: 5.3, 5.4, 5.5, 5.6_

- [x] 2. Handler
  - [x] 2.1 `lambdas/findings/handler.py`: routing, 401 before any read, 405, paginated `Query` on `status-index`, `GetItem` on Counters.
    - _Requirements: 2.1, 2.3, 2.6, 3.1, 3.4, 4.3, 6.1, 6.2_
  - [x] 2.2 Agent path: filters, top N, `total_matching`, `untrusted`, errors as data.
    - _Requirements: 5.1, 5.2, 5.3, 5.5, 5.6, 5.7_

- [x] 3. Infrastructure and IAM (single template)
  - [x] 3.1 Move the scanner from `infra/scan.yaml` into `infra/template.yaml`; delete `scan.yaml` and `samconfig-scan.toml`.
  - [x] 3.2 `Globals` (arm64, shared Layer), one `SharedLayer`, `DeletionPolicy: Retain` on tables, `status-index` GSI on Findings and PendingActions.
    - _Requirements: 6.1, 6.6_
  - [x] 3.3 `FindingsLogGroup`, `FindingsRole`, `FindingsFunction` with Function URL + CORS, outputs.
    - _Requirements: 6.3, 6.4, 6.5, 6.7_
  - [x] 3.4 `iam/findings-policy.json` identical to `FindingsRole`.
    - _Requirements: 6.3_

- [x] 4. Tests
  - [x] 4.1 Shared `tests/conftest.py` (paths, `load_handler`, IAM checks) and adapt `tests/test_scan.py`.
  - [x] 4.2 `tests/test_findings.py`: pure, handler with moto, scanner integration, IAM.
    - _Requirements: 1.*, 2.*, 3.*, 4.*, 5.*, 6.2, 6.3_
  - [x] 4.3 `pytest`, `cfn-lint infra/template.yaml`, `sam validate --lint`, `sam build`.

- [x] 5. Docs
  - [x] 5.1 `structure.md`: single template, `guardian_shared` package, roles, CORS, no Scan, new env vars.
  - [x] 5.2 Scanner spec and `add-scanner-check` skill: `scan.yaml` → `template.yaml`.
  - [x] 5.3 README: add the `findings` spec.
