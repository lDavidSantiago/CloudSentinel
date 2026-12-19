# Tasks: honeypot-collector

- [ ] 1. Pure rules in `lambdas/collector/rules.py`: parse, group by IP and window, score, normalize, fingerprint (Req 1.2, 1.3, 2)
- [ ] 2. Read new events from `honeypot-cowrie` with a cursor in `Counters` (Req 1.1)
- [ ] 3. Write `honeypot_attacker` findings with the shared layer; keep `blocked` (Req 3)
- [ ] 4. Explanations: fixed text below 5, cache, one Haiku call with `<untrusted_data>` (Req 4)
- [ ] 5. Daily budget and token logs (Req 4.5)
- [ ] 6. Stats in `honeypot_stats#<date>` (Req 5)
- [ ] 7. `infra/collector.yaml` with the role and the 2-minute schedule (Req 6)
- [ ] 8. Tests in `tests/test_collector.py` with sample events
- [ ] 9. Deploy and check against the running honeypot
