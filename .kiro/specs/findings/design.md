# Design Document

## Overview

`findings` is a read-only Lambda with two entry points in the same `handler(event, context)`:

```
Dashboard ──GET + x-guardian-secret──► Function URL ─┐
                                                     ├─► handler ─► Query status-index (Findings, PendingActions)
Agent ──lambda:InvokeFunction {filters}──────────────┘            └► GetItem Counters (ai_calls#date, honeypot_stats#date)
```

Pure logic (score, sort, stats, trimming, argument validation, Decimal conversion) lives in the shared Layer and has no boto3. The handler only does I/O and routing.

## Architecture

### Caller detection
- `"requestContext" in event` → HTTP call from the Function URL. AWS always adds `requestContext` to Function URL events, so an internet caller cannot skip the secret check.
- Otherwise → direct invoke by the agent, authorized by IAM (`lambda:InvokeFunction` only on this function's ARN).

### Request flow (dashboard)
1. Read `headers["x-guardian-secret"]` (Function URL headers are lowercase). Compare with `GUARDIAN_SECRET` using `hmac.compare_digest`. Missing env or mismatch → 401. No DynamoDB call before this check. The secret is checked first so an unauthenticated caller only ever sees 401.
2. Method must be `GET` (`requestContext.http.method`), else 405.
3. Query `Findings` `status-index` once per status (`open`, `pending`, `fixed`, `blocked`), following `LastEvaluatedKey`.
4. Query `PendingActions` `status-index` with `status = pending`.
5. `GetItem` on `Counters` for `ai_calls#<today UTC>` and `honeypot_stats#<today UTC>`.
6. Build `{score, findings, pending_actions, stats}`, convert Decimals, return 200.

### Request flow (agent)
1. Validate arguments (pure function). Invalid → `{"error": ...}`, no DynamoDB call.
2. If `status` is given, query only that status. Otherwise query `open` and `pending`.
3. Stats need every open/pending finding, so `open` and `pending` are always queried; `fixed`/`blocked` only when requested.
4. Filter by `severity`, `type`, `source` in Python, sort, keep `limit`, trim.
5. Return `{score, stats, total_matching, findings, untrusted}`. `untrusted` is `true` if any returned item comes from the honeypot.
6. Any exception → log it, return `{"error": "internal error"}`.

`pending_actions` (the list) is not returned to the agent: the agent creates them itself through `propose_fix`; the count is in `stats.pending_actions`.

## Components and Interfaces

### Layer `lambdas/shared/`
Module names are prefixed with `guardian_` because the Layer content is placed at the root of `/opt/python` and imported as top-level modules.

`guardian_findings.py` (pure):
- `SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "cost": 5}`
- `SEVERITY_ORDER = ["critical", "high", "medium", "low", "cost"]`
- `ACTIVE_STATUSES = ("open", "pending")`, `ALL_STATUSES = ("open", "pending", "fixed", "blocked")`
- `FINDING_TYPES` (the 9 types from `structure.md`), `SOURCES = ("scan", "honeypot")`
- `compute_score(findings) -> int`
- `sort_findings(findings) -> list`
- `compute_stats(findings, pending_count, ai_calls_item, honeypot_item, daily_limit, statuses) -> dict` (`by_status` only has the statuses that were read)
- `validate_agent_args(event) -> (args, error)`
- `trim_for_agent(finding) -> dict`
- `to_json_safe(obj)` → Decimal to int (if integral) or float, recursively.

`guardian_http.py` (pure):
- `is_http_event(event) -> bool`
- `http_method(event) -> str`
- `check_secret(headers, expected) -> bool`
- `json_response(status, body) -> dict` with `Content-Type: application/json` only (CORS is set by the Function URL).

### Lambda `lambdas/findings/handler.py`
- `handler(event, context)` routes to `_handle_http` or `_handle_agent`.
- `_query_by_status(table, status) -> list` with pagination.
- `_get_counter(key) -> dict | None`.
- boto3 resources are created at module level, outside the handler, for warm-start reuse.

### Agent trimmed finding
```json
{
  "finding_id": "honeypot_attacker#203.0.113.45",
  "type": "honeypot_attacker",
  "resource": "203.0.113.45",
  "resource_name": null,
  "severity": "high",
  "status": "open",
  "action": "block",
  "monthly_cost": null,
  "created_at": "2026-12-19T19:40:00Z",
  "summary": "<explanation.summary, max 300 chars>",
  "evidence": {"event_count": 412, "score": 9, "rule_hits": ["recon"], "commands": ["<max 5 x 200 chars>"]},
  "untrusted": true
}
```
Scan findings return `evidence` with values truncated to 300 characters and no `untrusted`.

### Agent arguments (toolSpec input for the future wrapper)
```json
{
  "type": "object",
  "properties": {
    "status":   {"type": "string", "enum": ["open", "pending", "fixed", "blocked"]},
    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "cost"]},
    "type":     {"type": "string", "enum": ["sg_open_ssh", "sg_open_rdp", "s3_public", "root_no_mfa", "old_access_key", "ec2_idle", "ebs_unattached", "eip_unused", "honeypot_attacker"]},
    "source":   {"type": "string", "enum": ["scan", "honeypot"]},
    "limit":    {"type": "integer", "minimum": 1, "maximum": 10}
  },
  "additionalProperties": false
}
```
The Lambda validates the same rules itself; it does not trust the model to respect the schema.

## Data Models

### GSI `status-index` (Findings and PendingActions)
- Partition key `status` (S), sort key `created_at` (S), projection `ALL`.
- Every writer must set `status` and `created_at`; rows without them do not appear in the index.
- Index reads are eventually consistent (a just-fixed finding may take under a second to move).

### Counters (read only)
- `ai_calls#YYYY-MM-DD` → `count`.
- `honeypot_stats#YYYY-MM-DD` → `events`, `incidents`, `suspicious`, `ai_calls`.

### Infrastructure (`infra/template.yaml`)
- Parameters: `GuardianSecret` (`NoEcho`, `MinLength: 16`), `DailyAiCalls` (default 50), `AllowedOrigin` (default `*`, set to the Amplify domain later).
- `FindingsTable` and `PendingActionsTable`: add `status` and `created_at` to `AttributeDefinitions` and the `status-index` GSI.
- `SharedLayer`: `AWS::Serverless::LayerVersion`, `ContentUri: ../lambdas/shared/`, `BuildMethod: python3.12`.
- `FindingsFunction`: `python3.12`, `CodeUri: ../lambdas/findings/`, `Handler: handler.handler`, `Layers: [!Ref SharedLayer]`, timeout 10 s, 256 MB, env vars `TABLE_FINDINGS`, `TABLE_PENDING_ACTIONS`, `TABLE_COUNTERS`, `GUARDIAN_SECRET`, `DAILY_AI_CALLS`.
- `FunctionUrlConfig`: `AuthType: NONE`; `Cors`: `AllowOrigins: [!Ref AllowedOrigin]`, `AllowMethods: [GET]`, `AllowHeaders: [x-guardian-secret, content-type]`, `MaxAge: 300`.
- Policies (same content as `iam/findings-policy.json`):
  - `dynamodb:Query` on `${FindingsTable.Arn}/index/status-index` and `${PendingActionsTable.Arn}/index/status-index`.
  - `dynamodb:GetItem` on `${CountersTable.Arn}`.
  - SAM adds `AWSLambdaBasicExecutionRole` for logs.
- Outputs: `FindingsFunctionUrl`, `FindingsFunctionArn` (the agent's role will need this ARN).

`iam/findings-policy.json` documents the same statements with `${...}` placeholders. The template is what gets deployed; both must stay in sync (checked by the IAM review hook).

## Error Handling

| Case | Dashboard (HTTP) | Agent (direct) |
|---|---|---|
| Wrong/missing secret | 401 `{"error": "unauthorized"}` | n/a |
| Method not GET | 405 | n/a |
| Invalid argument | n/a | `{"error": "invalid <name>: ..."}` |
| DynamoDB/other error | 500 `{"error": "internal error"}` | `{"error": "internal error"}` |

Details go to CloudWatch Logs (without the secret or full attacker data); callers only see generic messages.

## Testing Strategy

- `tests/conftest.py`: adds `lambdas/shared` to `sys.path` (same as the Layer at runtime) and sets fake AWS credentials and region.
- Every Lambda has a `handler.py`, so tests load it by path with `importlib` under a unique module name to avoid collisions.
- `tests/test_findings.py`:
  - Pure: score (empty → 100, fixed/blocked don't count, minimum 0, unknown severity), sort order, stats with and without counters, Decimal conversion, argument validation, trimming and `untrusted`.
  - Handler with `moto` (tables with the GSI): 401 without/with wrong secret and with empty env, 405, dashboard 200 with sorted findings and only pending actions, agent with no args (top 10), agent with filters, agent invalid args, error returned as data.
