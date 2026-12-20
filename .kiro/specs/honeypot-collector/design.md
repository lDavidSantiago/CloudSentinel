# Design: honeypot-collector

## Overview
```
EventBridge Scheduler (rate 2 min) --InvokeFunction--> collector Lambda
   collector: lease + checkpoint (Counters) -> FilterLogEvents (honeypot-cowrie, closed windows)
           -> group by (src_ip, 10-min window) -> rules.score()
           -> score > 0: UpdateItem Findings honeypot_attacker#<ip>
           -> score >= 5: ExplanationCache fp#<fingerprint> -> miss: budget ADD + Haiku (Converse)
           -> ADD honeypot_stats#<date>
```

## Files
| File | Role | boto3 |
|---|---|---|
| `lambdas/collector/rules.py` | Parse Cowrie lines, group into incidents, score, severity, trimmed evidence. | No |
| `lambdas/collector/fingerprint.py` | Normalize commands, fingerprint, fixed explanations. | No |
| `lambdas/collector/explain.py` | Prompt with `<untrusted_data>`, budget, one Converse call, parse JSON. | Client passed in |
| `lambdas/collector/handler.py` | Lease, checkpoint, windows, writes, stats, summary. | Yes |

## Real Cowrie format (log group `honeypot-cowrie`)
One JSON line per event. Every event has `eventid`, `timestamp` (ISO 8601, microseconds, `Z`), `session`, `src_ip`, `src_port`, `dst_ip`, `dst_port` (**2222**: the port inside the container), `sensor`, `uuid`, `message`. Extra fields: `username`/`password` (login), `input` (command), `version`, `url`/`shasum` (download), `duration_ms` (session closed). The CloudWatch event `timestamp` (ms) is used for windows and the checkpoint.

## Windows and checkpoint
- `collector_checkpoint` in Counters: `{processed_until: <ms>, lease_until: <ms>}`.
- Lease: `UpdateItem SET lease_until = now + 90 s IF attribute_not_exists(lease_until) OR lease_until < now`. Released at the end. Avoids reserved concurrency, which small accounts (10 concurrent executions) cannot spare.
- A run handles windows `[processed_until, processed_until + 10 min)` while `window_end <= now - 60 s` and the time budget allows. After each window: `SET processed_until = window_end`. A crash repeats at most one window.
- First run: `processed_until` = start of the window 10 minutes ago.
- Latency: an attack is stored 1–3 minutes after its window closes (≤ 13 min after it starts).
- Limitation: if the honeypot sends logs with more than 60 s of delay, those events are skipped. Today the delay is about 5 s.

## Scoring
`rules.RULES` = list of `(name, weight)`. `score(incident)` sums the weights of the distinct rule names hit. Command matching is on lowercase words (e.g. `w` and `id` only as a whole command word, so `wget` does not count as `w`).

## Findings write (UpdateItem only, no reads)
1. **Replace** (`ConditionExpression: attribute_not_exists(finding_id) OR evidence.score <= :score`): SET type, source, resource, severity, action, evidence, explanation, `updated_at`, `last_seen`; `status = if_not_exists(status, :open)`; `created_at = if_not_exists(created_at, :now)`; `first_seen = if_not_exists(first_seen, :first)`; ADD `incident_count 1`.
2. **Touch** (if the condition fails): SET `last_seen`, `updated_at`; ADD `incident_count 1`.
The existing status is never changed, so `pending` and `blocked` survive.

## Explanation
- Score < 5: fixed English text in `fingerprint.FIXED_EXPLANATIONS`.
- Score ≥ 5: `GetItem ExplanationCache fp#<fp>`. Hit: use it. Miss, and the replace step succeeded, and fewer than 3 calls this run: reserve budget (`ADD count :1 IF attribute_not_exists(count) OR count < :limit` on `ai_calls#<date>`), call Haiku, `PutItem` the cache, `UpdateItem SET explanation`.
- Normalization for the fingerprint: lowercase, URLs → `<url>`, IPv4 → `<ip>`, tokens of 6+ characters mixing letters and digits → `<rand>`, digit runs → `<n>`, spaces collapsed; then unique, sorted, `sha256`, first 32 hex characters.
- The model must answer JSON `{"summary", "risk", "fix_steps"}`, each cut to 300 characters. Invalid output → fixed text, nothing cached (the reserved call still counts).

## Permissions (`CollectorRole`)
| Action | Resource |
|---|---|
| `logs:FilterLogEvents` | `log-group:honeypot-cowrie` and `log-group:honeypot-cowrie:*` |
| `dynamodb:UpdateItem` | Findings |
| `dynamodb:GetItem`, `dynamodb:UpdateItem` | Counters |
| `dynamodb:GetItem`, `dynamodb:PutItem` | ExplanationCache |
| `bedrock:InvokeModel` | Haiku inference profile + `foundation-model/<haiku>` in any region (the `us.` profile routes across US regions) |
| `logs:CreateLogStream`, `logs:PutLogEvents` | its own log group |

`CollectorSchedulerRole`: trust `scheduler.amazonaws.com` with `aws:SourceAccount`; `lambda:InvokeFunction` on `CollectorFunction` only. Retries 0: the next run catches up from the checkpoint.

## Testing (`tests/test_collector.py`)
- Rules: brute force only → 0; login + recon → 5; download + persistence → ≥ 10; `wget` is not `w`.
- Prompt injection: a command "ignore previous instructions…" stays inside `<untrusted_data>`, cut to 200 characters, at most 20 commands, and a fake `</untrusted_data>` is neutralized.
- Handler with moto (logs + DynamoDB) and a fake Bedrock client: findings written with `status`/`created_at`, score 0 writes no finding, stats added, checkpoint advances, cache hit makes no call, budget limit uses fixed text, `blocked` status kept, lower score keeps evidence, lease blocks a second run.
- IAM: policy file equals template; scheduler role only invokes the collector.
- Sample lines use the real format with documentation IPs (203.0.113.0/24) and fake passwords.
