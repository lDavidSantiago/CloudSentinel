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
  src/                  # React app: components/, lib/ (api, stream parser, fixtures)
tests/                  # pytest, one file per Lambda: test_<lambda>.py
```

## Conventions
- Each Lambda has `handler.py` with the function `handler(event, context)`.
- Pure logic (rules, score, fingerprint) in functions without boto3, so they can be tested without AWS.
- Configuration only through environment variables: `TABLE_FINDINGS`, `TABLE_PENDING_ACTIONS`, `TABLE_COUNTERS`, `HONEYPOT_LOG_GROUP`, `HONEYPOT_NACL_ID`, `PROD_INSTANCE_ID`, `NEVER_BLOCK_IPS`, `AGENT_MODEL_ID`, `EXPLAIN_MODEL_ID`, `GUARDIAN_SECRET`, `DAILY_AI_CALLS`, `KEY_AGE_DAYS`.
- Finding type names in snake_case: `sg_open_ssh`, `sg_open_rdp`, `s3_public`, `root_no_mfa`, `old_access_key`, `ec2_idle`, `ebs_unattached`, `eip_unused`, `honeypot_attacker`.
- HTTP responses in JSON with `Content-Type: application/json`. CORS is configured only on each Function URL in `infra/template.yaml`; never add CORS headers in the handler (Lambda would send them twice and the browser rejects the response).
- Infrastructure: a single SAM template `infra/template.yaml` with the tables, `SharedLayer` and every Lambda (arm64). Each Lambda has its own explicit `AWS::IAM::Role` and `AWS::Logs::LogGroup`, identical to `iam/<lambda>-policy.json` (a test checks it). Tables use `DeletionPolicy: Retain`.
- Shared code is the package `lambdas/shared/guardian_shared/` (deployed as `SharedLayer`): finding format and constants (`findings.py`), score and stats (`score.py`), caller/HTTP helpers (`http.py`), DynamoDB writes (`store.py`), security group rule helpers (`sg_rules.py`). Code used by one Lambda only stays in that Lambda's folder, with a module name unique across Lambdas.
- No DynamoDB `Scan` in Lambdas. List by status with `Query` on the `status-index` GSI (Findings, PendingActions); every write must set `status` and `created_at`.
