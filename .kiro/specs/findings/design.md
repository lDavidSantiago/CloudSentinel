# Design Document

## Overview

`findings` is a read-only Lambda with two entry points in the same `handler(event, context)`:

```
Dashboard ──GET + x-guardian-secret──► Function URL ─┐
                                                     ├─► handler ─► Query status-index (Findings, PendingActions)
Agent ──lambda:InvokeFunction {filters}──────────────┘            └► GetItem Counters (ai_calls#date, honeypot_stats#date)
```

Pure logic (score, sort, stats, argument validation, trimming, Decimal conversion) has no boto3. The handler only does I/O and routing.

## Architecture

### Caller detection
- `"requestContext" in event` → HTTP call from the Function URL. AWS always adds `requestContext` to Function URL events, so an internet caller cannot skip the secret check.
- Otherwise → direct invoke by the agent, authorized by IAM (`lambda:InvokeFunction` only on this function's ARN).

### Request flow (dashboard)
1. Read `x-guardian-secret` (case-insensitive). Compare with `GUARDIAN_SECRET` using `hmac.compare_digest`. Missing env or mismatch → 401. No DynamoDB call before this check. The secret is checked first so an unauthenticated caller only ever sees 401.
2. Method must be `GET` (`requestContext.http.method`), else 405.
3. Query `Findings` `status-index` once per status (`open`, `pending`, `fixed`, `blocked`), following `LastEvaluatedKey`.
4. Query `PendingActions` `status-index` with `status = pending`.
5. `GetItem` on `Counters` for `ai_calls#<today UTC>` and `honeypot_stats#<today UTC>`.
6. Build `{score, findings, pending_actions, stats}`, convert Decimals, return 200.

### Request flow (agent)
1. Validate arguments (pure function). Invalid → `{"error": ...}`, no DynamoDB call.
2. `open` and `pending` are always queried (score and stats need them); `fixed`/`blocked` only when requested with `status`.
3. Filter by `severity`, `type`, `source` in Python, sort, keep `limit`, trim.
4. Return `{score, stats, total_matching, findings, untrusted}`. `untrusted` is `true` if any returned item comes from the honeypot.
5. Any exception → log it, return `{"error": "internal error"}`.

`pending_actions` (the list) is not returned to the agent: the agent creates them itself through `propose_fix`; the count is in `stats.pending_actions`.

## Components and Interfaces

### Shared package `lambdas/shared/guardian_shared/` (SharedLayer)
Shared with the scanner. Imported as `from guardian_shared.<module> import ...`.

- `findings.py` (contract, from the scanner): `FINDING_TYPES`, `SEVERITIES` (ordered critical → cost, also the sort order), `ACTIONS`, `SOURCES`, plus `STATUSES` and `ACTIVE_STATUSES` added here. `make_finding`, `finding_id`, `utc_now`.
- `score.py`: `SEVERITY_POINTS`, `compute_score`, `sort_findings`, `compute_stats(findings, pending_count, ai_calls_item, honeypot_item, daily_limit, statuses)` (`by_status` only has the statuses that were read).
- `http.py`: `is_function_url`, `http_method`, `authorized(event, expected)`, `to_json_safe`, `http_response(status, body)` (only `Content-Type`; CORS is on the Function URL), `log(level, msg, **fields)` (one JSON line). Used by `scan` too.
- `store.py` (from the scanner): `upsert_finding`. Sets `status` and `created_at`, so scanner rows appear in `status-index`.

### Lambda folder `lambdas/findings/`
- `agent_view.py` (pure, only used by this Lambda): `validate_args`, `matches`, `trim`.
- `handler.py`: `handler`, `_dashboard`, `_agent`, `_load(statuses)`, `_query_by_status(table, status)` with pagination.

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

### Infrastructure (single stack `infra/template.yaml`)
- Parameters: `GuardianSecret` (`NoEcho`, `MinLength: 16`), `DailyAiCalls` (default 50), `AllowedOrigin` (default `*`, set to the Amplify domain later).
- `Globals.Function`: `python3.12`, `arm64`, 256 MB, `Layers: [SharedLayer]`.
- Tables with `DeletionPolicy: Retain` and `UpdateReplacePolicy: Retain`; `status-index` GSI on `FindingsTable` and `PendingActionsTable`.
- `SharedLayer`: `ContentUri: ../lambdas/shared/`, `BuildMethod: python3.12`, arm64.
- `FindingsLogGroup` (`/aws/lambda/<stack>-findings`, 14 days) and `FindingsRole` (explicit, no managed policies):
  - `dynamodb:Query` on `${FindingsTable.Arn}/index/status-index` and `${PendingActionsTable.Arn}/index/status-index`.
  - `dynamodb:GetItem` on `${CountersTable.Arn}`.
  - `logs:CreateLogStream`, `logs:PutLogEvents` on its own log group only.
- `FindingsFunction` (`<stack>-findings`): env `TABLE_FINDINGS`, `TABLE_PENDING_ACTIONS`, `TABLE_COUNTERS`, `GUARDIAN_SECRET`, `DAILY_AI_CALLS`; Function URL `AuthType: NONE`, CORS `AllowOrigins: [AllowedOrigin]`, `AllowMethods: [GET]`, `AllowHeaders: [content-type, x-guardian-secret]`, `MaxAge: 300`.
- Outputs: `FindingsFunctionUrl`, `FindingsFunctionArn` (the agent's role will need this ARN).

`iam/findings-policy.json` has the same statements with the template's `${...}` placeholders; `tests/test_findings.py` checks they are identical.

## Error Handling

| Case | Dashboard (HTTP) | Agent (direct) |
|---|---|---|
| Wrong/missing secret | 401 `{"error": "unauthorized"}` | n/a |
| Method not GET | 405 | n/a |
| Invalid argument | n/a | `{"error": "invalid <name>: ..."}` |
| DynamoDB/other error | 500 `{"error": "internal error"}` | `{"error": "internal error"}` |

Details go to CloudWatch Logs (without the secret or full attacker data); callers only see generic messages.

## Testing Strategy

- `tests/conftest.py` (shared with the scanner): puts `lambdas/shared` and each Lambda folder on `sys.path` (same layout as Lambda), sets fake AWS credentials, loads each `handler.py` by path with `load_handler(name)`, and provides the IAM checks `assert_policy_file_matches` and `assert_role_follows_security_rules`.
- `tests/test_findings.py`:
  - Pure: score (empty → 100, fixed/blocked don't count, minimum 0, unknown severity), sort order, stats with and without counters, Decimal conversion, argument validation, trimming and `untrusted`, secret check.
  - Handler with `moto` (tables with the GSI): 401 without/with wrong secret and with empty env, 405, dashboard 200 with sorted findings and only pending actions, no CORS headers in the response, agent with no args (top 10), agent with filters, invalid args, error returned as data.
  - Integration with the scanner: a finding written by `guardian_shared.store.upsert_finding` is listed through `status-index`.
  - IAM: `iam/findings-policy.json` equals `FindingsRole`; only `Query` (on the indexes) and `GetItem`.
