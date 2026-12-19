# Requirements Document

## Introduction

The `findings` Lambda gives the dashboard and the investigator agent one read-only view of the account: the list of findings, the 0-100 score, the pending actions proposed by the agent, and daily statistics (issue #2).

It has two callers:
- **Dashboard**, through a Function URL (HTTP GET) protected by the `x-guardian-secret` header. It gets the full response.
- **Investigator agent**, through a direct `lambda:InvokeFunction` (already authorized by IAM). It gets a small, trimmed response and can filter with optional arguments.

The Lambda never uses DynamoDB `Scan`. It reads with `Query` on a `status-index` GSI and with `GetItem` on known counter keys.

## Requirements

### Requirement 1: Score

**User Story:** As a dashboard user, I want a 0-100 score, so that I know at a glance how safe my account is.

#### Acceptance Criteria

1. WHEN the score is computed, THE SYSTEM SHALL start at 100 and subtract, for each finding with `status` `open` or `pending`: critical 25, high 15, medium 8, low 3, cost 5.
2. THE SYSTEM SHALL never return a score below 0.
3. WHEN there are no `open` or `pending` findings, THE SYSTEM SHALL return a score of 100.
4. WHEN a finding has `status` `fixed` or `blocked`, THE SYSTEM SHALL NOT subtract it from the score.
5. WHEN a finding has an unknown severity, THE SYSTEM SHALL subtract 0 for it.
6. THE SYSTEM SHALL compute the score in a pure function without boto3, covered by pytest tests.

### Requirement 2: Dashboard response

**User Story:** As a dashboard user, I want the findings, pending actions and stats in one request, so that the dashboard loads with a single call.

#### Acceptance Criteria

1. WHEN the dashboard sends a GET request with the correct `x-guardian-secret` header, THE SYSTEM SHALL respond 200 with JSON `{score, findings, pending_actions, stats}`.
2. THE SYSTEM SHALL return findings of every status (`open`, `pending`, `fixed`, `blocked`), sorted by severity (critical, high, medium, low, cost, unknown last) and then by `created_at` ascending.
3. THE SYSTEM SHALL return in `pending_actions` only the rows of `PendingActions` with `status` `pending`.
4. THE SYSTEM SHALL convert every DynamoDB `Decimal` to `int` or `float` before serializing.
5. THE SYSTEM SHALL respond with `Content-Type: application/json`.
6. WHEN the request method is not GET, THE SYSTEM SHALL respond 405.

### Requirement 3: Dashboard authentication

**User Story:** As the account owner, I want the Function URL protected by a secret, so that strangers on the internet cannot read my findings.

#### Acceptance Criteria

1. WHEN an HTTP request has no `x-guardian-secret` header or a wrong value, THE SYSTEM SHALL respond 401 without reading DynamoDB.
2. THE SYSTEM SHALL compare the secret in constant time (`hmac.compare_digest`).
3. WHEN the `GUARDIAN_SECRET` environment variable is empty or missing, THE SYSTEM SHALL reject every HTTP request with 401 (fail closed).
4. THE SYSTEM SHALL never log or return the secret.

### Requirement 4: Stats

**User Story:** As a dashboard user, I want daily statistics, so that I can see open risk, money lost and honeypot activity.

#### Acceptance Criteria

1. THE SYSTEM SHALL return `stats` with:
   - `by_severity`: count of `open` and `pending` findings per severity.
   - `by_status`: count of findings per status.
   - `monthly_cost_open`: sum of `monthly_cost` of `open` and `pending` findings.
   - `pending_actions`: number of pending actions.
   - `ai_calls`: `{today, limit}` from `Counters` key `ai_calls#<UTC date>` (field `count`) and env `DAILY_AI_CALLS` (default 50).
   - `honeypot`: `{events, incidents, suspicious, ai_calls}` from `Counters` key `honeypot_stats#<UTC date>`.
2. WHEN a counter row does not exist yet, THE SYSTEM SHALL return 0 for its fields.
3. THE SYSTEM SHALL read counters only with `GetItem` on those two keys.

### Requirement 5: Agent tool

**User Story:** As the investigator agent, I want a small, filterable list of findings, so that I can prioritize without wasting tokens.

#### Acceptance Criteria

1. WHEN the Lambda is invoked directly (event without `requestContext`), THE SYSTEM SHALL skip the secret check.
2. WHEN the agent sends no arguments, THE SYSTEM SHALL return `score`, `stats`, and the top 10 `open` and `pending` findings sorted by severity.
3. WHERE the agent sends optional arguments, THE SYSTEM SHALL filter by them:
   - `status`: one of `open`, `pending`, `fixed`, `blocked`.
   - `severity`: one of `critical`, `high`, `medium`, `low`, `cost`.
   - `type`: one of the finding types in `structure.md`.
   - `source`: `scan` or `honeypot`.
   - `limit`: integer from 1 to 10 (default 10).
4. WHEN an argument has an invalid value or an unknown name, THE SYSTEM SHALL return `{"error": "<message>"}` without reading DynamoDB.
5. THE SYSTEM SHALL return each finding with only its key fields and text truncated to 300 characters, plus `total_matching` with the number of findings that matched before the limit.
6. WHEN a returned finding comes from the honeypot, THE SYSTEM SHALL mark it `"untrusted": true` and return at most 5 commands of 200 characters each.
7. WHEN any error happens, THE SYSTEM SHALL return `{"error": "<message>"}` instead of raising an exception.

### Requirement 6: Data access and infrastructure

**User Story:** As the security owner, I want least privilege and no scans, so that the Lambda is cheap and can only read what it needs.

#### Acceptance Criteria

1. THE SYSTEM SHALL read `Findings` and `PendingActions` only with `Query` on a GSI `status-index` (partition key `status`, sort key `created_at`, projection ALL), following `LastEvaluatedKey` pages.
2. THE SYSTEM SHALL NOT use DynamoDB `Scan`.
3. THE role of the Lambda SHALL allow only `dynamodb:Query` on the two `status-index` ARNs and `dynamodb:GetItem` on the `Counters` table, plus CloudWatch Logs for its own logs.
4. THE Lambda, its Function URL (GET, CORS for header `x-guardian-secret`) and the GSIs SHALL be defined in `infra/template.yaml`, with table names passed as `TABLE_FINDINGS`, `TABLE_PENDING_ACTIONS` and `TABLE_COUNTERS`.
5. CORS SHALL be configured only on the Function URL, never in the handler, so headers are not duplicated.
6. THE shared pure logic SHALL live in `lambdas/shared/` and be deployed as a Lambda Layer.
7. `GUARDIAN_SECRET` SHALL come from a `NoEcho` template parameter, never from the repository.
