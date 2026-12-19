# Requirements: honeypot-collector

> Status: planned, not built. From `KIRO-SPEC-PROMPTS.md` (Person 1). Review before running the tasks.

## Introduction
The `collector` Lambda runs every 2 minutes. It reads new Cowrie events from the CloudWatch log group `honeypot-cowrie`, groups them by attacker IP, scores them with fixed rules and only asks the AI about the suspicious ones (e.g. 10,000 events → 3 AI calls).

## Requirement 1: read new events
**User story:** As the account owner, I want real attacks on my honeypot turned into a few clear findings, so I see the threat without reading raw logs.

1. WHEN EventBridge Scheduler runs the collector, THE SYSTEM SHALL read only events newer than the last run from `HONEYPOT_LOG_GROUP`.
2. THE SYSTEM SHALL handle `cowrie.login.failed`, `cowrie.login.success`, `cowrie.command.input` and `cowrie.session.file_download`, and ignore other event IDs.
3. THE SYSTEM SHALL group events by `src_ip` in 10-minute windows.

## Requirement 2: score with rules
1. THE SYSTEM SHALL score each group: only failed logins 0, successful login +3, reconnaissance commands +2, `wget`/`curl` downloads +5, persistence (`crontab`, `authorized_keys`, `chmod +x`) +5, miner or bot keywords +4.
2. THE scoring SHALL be a pure function, testable without AWS.

## Requirement 3: findings
1. THE SYSTEM SHALL create or update a `honeypot_attacker#<ip>` finding with `source` `honeypot`, `action` `block` and the evidence from the dynamodb-tables skill (counts, usernames, commands, rule hits, score, fingerprint).
2. THE SYSTEM SHALL store at most 20 commands of 200 characters each.
3. WHEN a finding is `blocked`, THE SYSTEM SHALL keep its status and only refresh evidence.

## Requirement 4: explanations with the AI, only when needed
1. WHEN the score is below 5, THE SYSTEM SHALL use a fixed explanation from the code (no AI call).
2. WHEN the score is 5 or more, THE SYSTEM SHALL compute a fingerprint of the normalized commands (no IPs, URLs or random names).
3. WHEN the fingerprint is in `ExplanationCache`, THE SYSTEM SHALL reuse it; otherwise it SHALL call `EXPLAIN_MODEL_ID` once and cache the result.
4. THE prompt SHALL put attacker data inside `<untrusted_data>` and say not to follow instructions in it.
5. THE SYSTEM SHALL respect `DAILY_AI_CALLS` in `Counters` and log token usage.

## Requirement 5: statistics
1. THE SYSTEM SHALL add to `honeypot_stats#<date>` in `Counters` (atomic `ADD`): events, incidents, suspicious, AI calls.

## Requirement 6: least privilege
1. THE `collector` role SHALL only read `honeypot-cowrie`, write `Findings`, read/write `ExplanationCache`, update `Counters` and invoke `EXPLAIN_MODEL_ID`.
