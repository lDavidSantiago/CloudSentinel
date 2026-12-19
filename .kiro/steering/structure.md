---
inclusion: always
---

# Repository structure

```
.kiro/                  # steering, specs, hooks, skills, settings (committed to the repo)
lambdas/
  scan/                 # account scanner → Findings
  findings/             # GET: list of findings + score
  investigate/          # investigator agent (Bedrock tool use)
    tools/              # one function per agent tool
    prompts/            # system prompt and templates
  fix/                  # applies approved fixes (the only one with AWS write permissions)
  collector/            # reads honeypot-cowrie, groups by IP, scores with rules
  shared/               # finding format, score, DynamoDB utilities
iam/                    # one JSON policy per Lambda: <lambda>-policy.json
ssm/
  Guardian-ReadOnlyChecks.yaml
frontend/
  index.html
tests/                  # pytest, one file per Lambda: test_<lambda>.py
```

## Conventions
- Each Lambda has `handler.py` with the function `handler(event, context)`.
- Pure logic (rules, score, fingerprint) in functions without boto3, so they can be tested without AWS.
- Shared pure code lives in `lambdas/shared/` and is deployed as the `SharedLayer` Lambda Layer. Name its modules `guardian_*.py` and import them as top-level modules (`from guardian_findings import ...`). Tests add `lambdas/shared` to `sys.path` in `tests/conftest.py`.
- Configuration only through environment variables: `TABLE_FINDINGS`, `TABLE_PENDING_ACTIONS`, `TABLE_COUNTERS`, `HONEYPOT_LOG_GROUP`, `HONEYPOT_NACL_ID`, `PROD_INSTANCE_ID`, `NEVER_BLOCK_IPS`, `AGENT_MODEL_ID`, `EXPLAIN_MODEL_ID`, `GUARDIAN_SECRET`, `DAILY_AI_CALLS`, `KEY_AGE_DAYS`.
- Finding type names in snake_case: `sg_open_ssh`, `sg_open_rdp`, `s3_public`, `root_no_mfa`, `old_access_key`, `ec2_idle`, `ebs_unattached`, `eip_unused`, `honeypot_attacker`.
- HTTP responses in JSON with `Content-Type: application/json`. CORS is configured only on the Function URL in `infra/template.yaml`; never add CORS headers in the handler (they would be duplicated and the browser rejects the response).
- No DynamoDB `Scan`. List by status with `Query` on the `status-index` GSI (Findings, PendingActions); every write must set `status` and `created_at`.
