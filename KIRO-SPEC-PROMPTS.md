# Prompts to create the specs in Kiro

In Kiro: **Specs → +** panel → **Feature** → **Requirements-First** → paste the prompt.
Review `requirements.md` before generating `design.md`, and `design.md` before `tasks.md`.
Run the tasks from `tasks.md`.

---

## Person 2 — `account-scanner`
```
Spec: account-scanner. Lambda lambdas/scan that scans the AWS account with boto3 (read-only, SecurityAudit policy) and stores findings in the DynamoDB table Findings using the format from tech.md.
Checks: sg_open_ssh (22 to 0.0.0.0/0), sg_open_rdp (3389), s3_public, root_no_mfa, old_access_key (age > KEY_AGE_DAYS, configurable, 0 in demo), ec2_idle (average CPU < 5% over the last 24h via CloudWatch), ebs_unattached, eip_unused.
Skip resources tagged guardian:role = honeypot. Idempotent finding_id = <type>#<resource>. Severities and actions per security.md (fix only if reversible, otherwise manual).
Also: lambdas/findings (GET with header x-guardian-secret) that returns the findings and the 0-100 score from product.md; and an explainer using EXPLAIN_MODEL_ID that explains each TYPE only once in English and stores it in ExplanationCache.
Requirements in EARS notation. Include pytest tests with moto.
```

## Person 2 — `investigator-agent`
```
Spec: investigator-agent. Lambda lambdas/investigate with a Bedrock agent (Converse API, tool use, AGENT_MODEL_ID) that investigates the open findings and returns a prioritized plan as JSON in English: {"priorities":[{"finding_id","why","evidence","action": "propose_fix|manual|ignore"}],"summary"}.
Tools (read-only): list_findings, get_resource_details(resource_id), get_honeypot_activity(port, hours) from CloudWatch Logs honeypot-cowrie, check_server(check) via SSM Run Command ONLY with the Guardian-ReadOnlyChecks document (see ssm/), get_recent_changes(resource_id) from CloudTrail LookupEvents, get_cost(resource_id) with a price table, and propose_fix(finding_id, reason) which only creates a pending row in PendingActions.
Limits: MAX_STEPS=8, maxTokens 1500, daily limit in Counters, log tokens. Honeypot data inside <untrusted_data>. Small tool outputs, and errors returned as data.
Fallback: if the loop fails, a single call without tools.
Every other Guardian Lambda (scan, findings, collector, ...) is also an agent tool, invoked directly with lambda:InvokeFunction; add each one as it is finished (see "Agent tools" in tech.md). Never fix.
Follow security.md and the add-agent-tool skill. EARS requirements and pytest tests.
```

## Person 1 — `honeypot-collector`
```
Spec: honeypot-collector. Lambda lambdas/collector run by EventBridge every 2 minutes. Reads new events from the honeypot-cowrie log group (Cowrie JSON: cowrie.login.failed, cowrie.login.success, cowrie.command.input, cowrie.session.file_download), groups them by src_ip in 10-minute windows and computes a score with rules: only failed logins 0, successful login +3, reconnaissance commands +2, wget/curl downloads +5, persistence crontab/authorized_keys/chmod +x +5, miner or bot keywords +4.
Creates or updates honeypot_attacker findings (action block) in Findings. If score < 5: fixed explanation in code. If >= 5: fingerprint of normalized commands (no IPs, URLs or random names); if the fingerprint is in ExplanationCache it is reused, otherwise call EXPLAIN_MODEL_ID once, with the data inside <untrusted_data>, max 20 commands of 200 characters each.
Store statistics (events, incidents, suspicious, AI calls) for the dashboard. EARS requirements and pytest tests with sample events.
```

## Person 1 — `approval-fixer`
```
Spec: approval-fixer. Lambda lambdas/fix (Function URL POST with header x-guardian-secret) that receives ONLY finding_id or action_id, looks up the resource in DynamoDB and applies the approved fix:
sg_open_ssh/sg_open_rdp → revoke the ingress rule; s3_public → PutPublicAccessBlock; old_access_key → deactivate the key; ec2_idle → stop the instance; honeypot_attacker → deny rule in the NACL HONEYPOT_NACL_ID with rule number 1-50.
Validate IP: public IPv4 /32, not in NEVER_BLOCK_IPS. Never touch resources tagged guardian:role = honeypot except the NACL. Store an audit record (approved_by, fixed_at, rule). Undo action to revert. Minimal IAM policy in iam/fix-policy.json.
EARS requirements (include rejections) and pytest tests with moto.
```

## Person 3 — `dashboard`
```
Spec: dashboard. A single frontend/index.html with plain JavaScript (no frameworks). Shows: large 0-100 score, list of findings by severity with explanation in English and monthly cost, "Real attacks" section with honeypot statistics (events → incidents → suspicious → AI calls), Scan button (POST scan), Investigate button (POST investigate) that shows the agent's plan, and Approve/Block/Undo buttons that call fix.
Lambda URLs and the secret in a CONFIG object at the top of the file. Sends x-guardian-secret. Escapes all text coming from the honeypot (never innerHTML with attacker data). Works first with fake data (fixtures) and then with the real URLs. Clean, responsive design.
EARS requirements.
```
