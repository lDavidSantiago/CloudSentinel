# Implementation Plan

- [x] 1. Shared pure logic in the Layer
  - [x] 1.1 Create `lambdas/shared/guardian_findings.py` with constants, `compute_score`, `sort_findings`, `to_json_safe`.
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 2.2, 2.4_
  - [x] 1.2 Add `compute_stats` to `guardian_findings.py`.
    - _Requirements: 4.1, 4.2_
  - [x] 1.3 Add `validate_agent_args` and `trim_for_agent` to `guardian_findings.py`.
    - _Requirements: 5.3, 5.4, 5.5, 5.6_
  - [x] 1.4 Create `lambdas/shared/guardian_http.py` with `is_http_event`, `check_secret`, `json_response`.
    - _Requirements: 2.5, 3.2, 3.3, 5.1_

- [x] 2. Pure logic tests
  - [x] 2.1 Create `tests/conftest.py` (Layer path, fake AWS credentials, load handler by path).
  - [x] 2.2 Pure tests in `tests/test_findings.py`: score, sort, stats, Decimal, args, trimming.
    - _Requirements: 1.*, 2.2, 2.4, 4.*, 5.3–5.6_

- [x] 3. Handler
  - [x] 3.1 Create `lambdas/findings/handler.py`: routing, 405, 401 before any read, paginated `Query` on `status-index`, `GetItem` on Counters.
    - _Requirements: 2.1, 2.3, 2.6, 3.1, 3.4, 4.3, 6.1, 6.2_
  - [x] 3.2 Agent path: filters, top N, `total_matching`, `untrusted`, errors as data.
    - _Requirements: 5.1, 5.2, 5.3, 5.5, 5.6, 5.7_
  - [x] 3.3 Handler tests with `moto` (tables with GSI): 401/405/200 dashboard, agent without args, with filters, invalid args, error as data.
    - _Requirements: 2.*, 3.*, 5.*_

- [x] 4. Infrastructure and IAM
  - [x] 4.1 `infra/template.yaml`: add `status-index` GSI to `FindingsTable` and `PendingActionsTable`.
    - _Requirements: 6.1_
  - [x] 4.2 `infra/template.yaml`: parameters, `SharedLayer`, `FindingsFunction` with Function URL + CORS, policies, outputs.
    - _Requirements: 6.3, 6.4, 6.5, 6.6, 6.7_
  - [x] 4.3 Create `iam/findings-policy.json` matching the template policies.
    - _Requirements: 6.3_
  - [x] 4.4 Validate with `sam validate --lint` and `sam build`.

- [ ] 5. Docs and PR
  - [x] 5.1 `structure.md`: add `TABLE_PENDING_ACTIONS` and `TABLE_COUNTERS`; note CORS lives on the Function URL.
  - [x] 5.2 README: add the `findings` spec to the specs list.
  - [ ] 5.3 Open PR "Closes #2" with a team note: `status` and `created_at` are required on every write; the tables skill must mention the GSI.
