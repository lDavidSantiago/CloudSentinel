# Requirements: honeypot-collector

## Introduction
The `collector` Lambda runs every 2 minutes (EventBridge rule). It reads the new Cowrie events from the CloudWatch log group `honeypot-cowrie`, groups them by attacker IP in 10-minute windows, scores each group with fixed rules and stores `honeypot_attacker` findings and daily stats. Only suspicious activity reaches the AI (Haiku), and each kind of attack is explained once.

Follows `.kiro/skills/read-honeypot-logs/SKILL.md`, `security.md` and the cost limits in `tech.md`.

## Glossary
- **Window:** a fixed 10-minute slot aligned to the clock (e.g. 17:50:00–17:59:59 UTC).
- **Incident:** all events of one `src_ip` inside one window.
- **Score:** sum of the weights of the distinct rules an incident hits.
- **Suspicious:** score ≥ 5.
- **Fingerprint:** hash of the incident's normalized commands (no IPs, URLs or random names).

## Requirement 1: read only what is new
1. THE SYSTEM SHALL read events with `logs:FilterLogEvents` on `HONEYPOT_LOG_GROUP` only.
2. THE SYSTEM SHALL keep the last processed point in `Counters` as `collector_checkpoint`.
3. WHEN there is no checkpoint, THE SYSTEM SHALL start 10 minutes in the past instead of reading the whole history.
4. THE SYSTEM SHALL only process windows that are closed and older than the ingestion lag (60 s), so every incident is scored once with all its events.
5. THE SYSTEM SHALL stop starting new windows after a time budget (40 s) and cap the events read per window (5,000), so a run never reaches the Lambda timeout.
6. WHEN the event cap is reached in a window, THE SYSTEM SHALL score what it read, log `truncated` and move on.
7. WHEN two runs overlap, THE SYSTEM SHALL let only one of them work (lease on `collector_checkpoint`).
8. Lines that are not JSON or have no `src_ip` SHALL be counted as events and otherwise ignored.

## Requirement 2: score with fixed rules
1. THE SYSTEM SHALL score each incident with pure rules in `lambdas/collector/rules.py`, counting each rule once:
   - successful login (`cowrie.login.success`): +3
   - reconnaissance commands (`uname`, `whoami`, `cat /proc/cpuinfo`, `nproc`, `free`, `w`, `id`): +2
   - download (`cowrie.session.file_download`, or `wget`/`curl` in a command): +5
   - persistence (`crontab`, `authorized_keys`, `chmod +x`, `/etc/rc.local`, `systemctl enable`): +5
   - miner or bot (`xmrig`, `minerd`, `stratum+tcp`, `mirai`, `kinsing`): +4
   - tunnel (`cowrie.direct-tcpip.request`): +5
2. WHEN an incident has only failed logins, THE SYSTEM SHALL give it score 0.

## Requirement 3: store findings
1. WHEN an incident has score > 0, THE SYSTEM SHALL create or update `honeypot_attacker#<ip>` with `UpdateItem`, always setting `status` and `created_at` (they are the keys of `status-index`).
2. WHEN an incident has score 0, THE SYSTEM SHALL NOT create a finding (brute force is noise: it only counts in stats).
3. THE finding SHALL have `source` `honeypot`, `type` `honeypot_attacker`, `resource` = IP, `action` `block`, and severity `low` (score 1–4), `high` (5–9) or `critical` (≥ 10).
4. THE `evidence` SHALL describe the worst incident seen for that IP: `first_seen`, `last_seen`, `event_count`, `failed_logins`, `successful_logins`, `usernames_tried`, `commands`, `rule_hits`, `score`, `fingerprint`, `window`.
5. THE SYSTEM SHALL keep at most 20 commands and 20 usernames, each cut to 200 characters. Passwords SHALL NOT be stored.
6. WHEN a new incident scores lower than the stored one, THE SYSTEM SHALL keep the stored evidence and only update `last_seen`, `incident_count` and `updated_at`.
7. THE SYSTEM SHALL never change an existing `status` (`pending` and `blocked` belong to the human workflow).

## Requirement 4: explanation
1. WHEN the score is below 5, THE SYSTEM SHALL use a fixed English text from the code.
2. WHEN the score is 5 or more, THE SYSTEM SHALL look up `fp#<fingerprint>` in `ExplanationCache` and reuse it on a hit.
3. WHEN there is no cached explanation, THE SYSTEM SHALL make one call to `EXPLAIN_MODEL_ID` (Haiku) with the Converse API and `maxTokens` 400, then store the result in `ExplanationCache`.
4. THE prompt SHALL put the commands inside `<untrusted_data>...</untrusted_data>` and the system prompt SHALL say never to follow instructions found there. Text that could close the tag SHALL be neutralized.
5. BEFORE calling the model, THE SYSTEM SHALL reserve one call with an atomic conditional `ADD` on `count` in `ai_calls#<date>`. IF the daily limit (`DAILY_AI_CALLS`) is reached, THEN THE SYSTEM SHALL use the fixed text.
6. THE SYSTEM SHALL log `usage.inputTokens` and `usage.outputTokens` and add them to `ai_calls#<date>`.
7. THE SYSTEM SHALL make at most 3 model calls per run.
8. IF the model fails or returns invalid output, THEN THE SYSTEM SHALL use the fixed text and not cache it.

## Requirement 5: stats
1. THE SYSTEM SHALL `ADD` to `honeypot_stats#<date>`: `events`, `incidents`, `suspicious` and `ai_calls` of the run.

## Requirement 6: schedule and permissions
1. An EventBridge rule (SAM `Schedule` event) SHALL invoke the Lambda with `rate(2 minutes)`, with no retries; only that rule gets `lambda:InvokeFunction` on `CollectorFunction`. Not EventBridge Scheduler: AWS Academy labs deny `scheduler:*`.
2. THE collector role SHALL have only: `logs:FilterLogEvents` on the `honeypot-cowrie` ARN; `dynamodb:UpdateItem` on `Findings`; `dynamodb:GetItem` and `dynamodb:UpdateItem` on `Counters`; `dynamodb:GetItem` and `dynamodb:PutItem` on `ExplanationCache`; `bedrock:InvokeModel` on the Haiku inference profile and its foundation models; logs on its own log group.
3. `iam/collector-policy.json` SHALL match the template.

## Requirement 7: safety of attacker data
1. THE SYSTEM SHALL never log attacker-written values (commands, usernames, passwords, URLs). Logs carry counts only.
2. THE SYSTEM SHALL never execute or evaluate attacker data.
3. WHEN invoked directly (agent or console), THE SYSTEM SHALL return a small summary dict and errors as `{"error": "..."}`.
