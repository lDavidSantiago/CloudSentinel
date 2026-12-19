# Design: honeypot-collector

> Status: planned, not built.

## Overview
```
Honeypot EC2 (Cowrie, Docker) ──JSON logs──► CloudWatch Logs: honeypot-cowrie
                                                   │  every 2 min (EventBridge Scheduler)
                                                   ▼
                                          collector Lambda
                                   group by IP → rules → score
                                   ├─ score < 5 ──► fixed explanation
                                   └─ score ≥ 5 ──► fingerprint ──► ExplanationCache hit? ──no──► Haiku (once)
                                                   ▼
                                    Findings (honeypot_attacker#<ip>)  +  Counters (honeypot_stats#<date>)
```

## Code (planned)
| File | Role |
|---|---|
| `lambdas/collector/handler.py` | Read the window, group, score, write findings and stats. |
| `lambdas/collector/rules.py` | Pure: parse events, score, normalize commands, fingerprint. |
| `lambdas/collector/explain.py` | Cache lookup, the one Bedrock call, `<untrusted_data>` prompt. |
| `lambdas/shared/guardian_shared/` | Reuse `make_finding()` and `upsert_finding()` from the scanner. |
| `infra/collector.yaml` | Lambda, role, schedule, imports from `cloudsentinel-data`. |

## Decisions
- **Last-run marker** in `Counters` (`collector_cursor`) so each event is read once.
- **Fingerprint** = SHA-256 of the sorted, normalized commands; same behaviour → same cached explanation.
- **Reuse the shared layer** from `account-scanner` so finding shapes stay identical.

## Testing
`tests/test_collector.py` with sample Cowrie events: each rule, the < 5 / ≥ 5 paths, cache hit and miss (Bedrock mocked), truncation, and the `<untrusted_data>` wrapper.
