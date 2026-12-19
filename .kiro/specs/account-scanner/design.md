# Design: account-scanner (MVP, issue #1)

## Overview
```
Dashboard --POST + x-guardian-secret--> Function URL --+
                                                       +--> scan Lambda --DescribeSecurityGroups--> EC2
Investigator agent --lambda:InvokeFunction-------------+         |
                                                                 +--UpdateItem--> Findings (data stack)
```

## Stacks
- `infra/template.yaml` (stack `cloudsentinel-data`): the DynamoDB tables. Not changed.
- `infra/template.yaml` (single stack with the tables and every Lambda): `SharedLayer`, `ScanLogGroup`, `ScanRole`, `ScanFunction` with its Function URL. It references the table directly with `!Ref FindingsTable` / `${FindingsTable.Arn}`. (Moved from a separate `infra/scan.yaml` stack so every Lambda shares one template and one Layer.)
- `GuardianSecret` is a `NoEcho` parameter without a default, passed with `--parameter-overrides` at deploy time.

## Code
| File | Role |
|---|---|
| `lambdas/shared/guardian_shared/findings.py` | Finding types, `make_finding()`, `utc_now()`. Pure logic. |
| `lambdas/shared/guardian_shared/store.py` | `upsert_finding()` with `UpdateItem` only. |
| `lambdas/scan/checks.py` | `open_to_internet()`, `is_honeypot()` (pure) and `check_sg_open_ssh(clients)`. |
| `lambdas/scan/handler.py` | `handler(event, context)`, `CHECKS`, caller detection, auth, response shape. |

`SharedLayer` uses `ContentUri: ../lambdas/shared/` and `BuildMethod: python3.12`. `sam build` copies the folder into `python/`, so the package is at `/opt/python/guardian_shared`. The package name avoids a clash with the future `lambdas/findings/` Lambda.

## Caller detection
- Function URL events always contain `requestContext`. Those requests must pass the secret check.
- Direct invokes are plain JSON. SAM adds the public `lambda:InvokeFunction` permission with `InvokedViaFunctionUrl = true`, so the internet cannot invoke the function directly and skip the header check. Only principals with IAM permission (later, the `investigate` role) can.

## Storage (`upsert_finding`)
1. `UpdateItem` with condition `attribute_not_exists(finding_id) OR status IN (open, fixed)`. It sets every field, `status = open`, clears `fixed_at`/`approved_by`, and uses `if_not_exists` for `created_at`, `monthly_cost` and `explanation`. `ReturnValues = ALL_OLD` tells whether it was created, updated or reopened.
2. If the condition fails (status `pending` or `blocked`), a second `UpdateItem` refreshes only `evidence`, `resource_name` and `updated_at`.

No reads, no `PutItem`. Numbers are integers (boto3 accepts `int`); `monthly_cost` must be `Decimal` when a cost check uses it.

## Not in this MVP
- The scanner does not close findings when the rule disappears; only `fix` marks findings as `fixed`.
- The agent tool wrapper (`lambdas/investigate/tools/scan.py`) is added with the `investigate` Lambda.
- Explanations (`explanation`) are filled by the explainer, never by the scanner.

## Testing
`tests/test_scan.py` with `moto`: the three acceptance cases of issue #1, caller detection, 405/500, IPv6, port ranges, idempotency, reopen of `fixed`, `pending`/`blocked` kept, and checks that `iam/scan-policy.json` matches the template and follows `security.md`.
