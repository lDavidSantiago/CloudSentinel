# Tasks: honeypot-collector

- [x] 1. Pure logic
  - [x] 1.1 `rules.py`: parse lines, incidents by (src_ip, 10-min window), rules and weights, severity, trimmed evidence (Req 2, 3.3–3.5)
  - [x] 1.2 `fingerprint.py`: normalization, fingerprint, fixed explanations (Req 4.1, 4.2)
- [x] 2. `explain.py`: prompt with `<untrusted_data>`, budget reservation, Converse with maxTokens 400, token logging, JSON parsing (Req 4.3–4.8)
- [x] 3. `handler.py`: lease, checkpoint, closed windows, caps, findings UpdateItem, cache, stats, summary (Req 1, 3, 5, 7)
- [x] 4. Infra in `infra/template.yaml`: `CollectorLogGroup`, `CollectorRole`, `CollectorFunction`, `CollectorSchedulerRole`, `CollectorSchedule` (Req 6)
- [x] 5. `iam/collector-policy.json` identical to the template (Req 6.3)
- [x] 6. `tests/test_collector.py` (all requirements)
- [x] 7. Fix the skill `read-honeypot-logs`: `dst_port` 22 → 2222, `duration` → `duration_ms`
- [x] 8. Validate: `pytest`, `cfn-lint`, `sam validate --lint`, `sam build`
- [ ] 9. Deploy and check with real honeypot events
