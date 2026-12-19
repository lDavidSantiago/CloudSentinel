# Requirements: account-scanner (MVP, issue #1)

## Introduction
The `scan` Lambda reads the AWS account and stores in the `Findings` table every security group that leaves SSH open to the whole internet. The MVP (issue #1) covered `sg_open_ssh`. Requirements 7–10 add `sg_open_rdp`, `s3_public`, `root_no_mfa`, `old_access_key`, `ec2_idle`, `ebs_unattached` and `eip_unused`, following the `add-scanner-check` skill.

The Lambda has two callers: the dashboard (Function URL) and the investigator agent (direct invoke, see "Agent tools" in `tech.md`).

## Requirement 1: detect SSH open to the internet
**User story:** As the account owner, I want to know which security groups let anyone on the internet try to log in over SSH, so I can close them.

1. WHEN a scan runs AND a security group has an inbound rule that covers TCP port 22 from `0.0.0.0/0`, THE SYSTEM SHALL store a finding with `finding_id` `sg_open_ssh#<group_id>`, `type` `sg_open_ssh`, `source` `scan`, `severity` `high`, `action` `fix` and `status` `open`.
2. WHEN the rule allows `::/0` (IPv6) instead of `0.0.0.0/0`, THE SYSTEM SHALL treat it the same way.
3. WHEN the rule is "all traffic" (protocol `-1`) or a TCP port range that includes 22, THE SYSTEM SHALL treat it as SSH open.
4. THE SYSTEM SHALL store `evidence` with `port` (22), `cidr` (the first open CIDR) and `rules` (up to 5 matching rules).
5. THE SYSTEM SHALL store `resource_name` with the group name, and `created_at`/`updated_at` as ISO 8601 UTC ending in `Z`.
6. WHEN the rule allows only private ranges or prefix lists, THE SYSTEM SHALL NOT create a finding.

## Requirement 2: never touch the honeypot
1. WHEN a security group has the tag `guardian:role = honeypot`, THE SYSTEM SHALL NOT create a finding for it.

## Requirement 3: idempotent storage
1. WHEN a scan finds the same group again, THE SYSTEM SHALL update the same row and keep its original `created_at` and any cached `explanation`.
2. WHEN the existing finding is `fixed` AND the open rule is still present, THE SYSTEM SHALL set `status` back to `open` and clear `fixed_at` and `approved_by`.
3. WHEN the existing finding is `pending` or `blocked`, THE SYSTEM SHALL keep its `status` and only refresh `evidence`, `resource_name` and `updated_at`.
4. THE SYSTEM SHALL write to `Findings` only with `UpdateItem`.

## Requirement 4: Function URL for the dashboard
1. WHEN a request arrives through the Function URL without the `x-guardian-secret` header, or with a wrong value, THE SYSTEM SHALL respond `401` before scanning.
2. WHEN `GUARDIAN_SECRET` is not configured, THE SYSTEM SHALL respond `401` (fail closed).
3. THE SYSTEM SHALL compare the secret in constant time (`hmac.compare_digest`).
4. WHEN an authorized request uses a method other than `POST`, THE SYSTEM SHALL respond `405`.
5. THE SYSTEM SHALL respond in JSON with `Content-Type: application/json`. CORS is configured on the Function URL, not in the response (it would be duplicated).
6. IF the scan fails, THEN THE SYSTEM SHALL respond `500` with `{"error": "scan failed"}` and no internal details.

## Requirement 5: tool for the investigator agent
1. WHEN the Lambda is invoked directly (event without `requestContext`), THE SYSTEM SHALL skip the header check (IAM already authorized the caller).
2. THE SYSTEM SHALL return a small dict: `count`, `results` per outcome, the first 10 `findings` and `truncated`.
3. IF the scan fails, THEN THE SYSTEM SHALL return `{"error": "<message>"}` (at most 300 characters) instead of raising.

## Requirement 6: least privilege
1. THE `scan` role SHALL have only read actions for the checks (see Requirement 10), `dynamodb:UpdateItem` on the `Findings` ARN, `dynamodb:Query` on `Findings/index/status-index`, and `logs:CreateLogStream`/`logs:PutLogEvents` on its own log group.
2. THE `scan` role SHALL NOT have managed policies (no `SecurityAudit`, no `AWSLambdaBasicExecutionRole`).
3. `iam/scan-policy.json` SHALL match the policy of `ScanRole` in `infra/template.yaml`.

## Requirement 7: more security checks
1. WHEN a security group allows TCP 3389 from `0.0.0.0/0` or `::/0`, THE SYSTEM SHALL store `sg_open_rdp#<group_id>` with `severity` `high` and `action` `fix`.
2. WHEN a bucket is public through its policy (`PolicyStatus.IsPublic`) or its ACL (AllUsers or AuthenticatedUsers) AND neither the account nor the bucket has all four Block Public Access settings on, THE SYSTEM SHALL store `s3_public#<bucket>` with `severity` `critical` and `action` `fix`.
3. WHEN the account-level Block Public Access is fully on, THE SYSTEM SHALL NOT read any bucket.
4. WHEN `AccountMFAEnabled` is 0, THE SYSTEM SHALL store `root_no_mfa#<account_id>` with `severity` `critical` and `action` `manual`.
5. WHEN an `Active` access key is at least `KEY_AGE_DAYS` days old (default 90, 0 in a demo), THE SYSTEM SHALL store `old_access_key#<access_key_id>` with `severity` `high` and `action` `fix`. Inactive keys SHALL NOT be reported.

## Requirement 8: cost checks
1. WHEN a running instance launched more than 24 h ago has an average `CPUUtilization` under 5% over the last 24 h, THE SYSTEM SHALL store `ec2_idle#<instance_id>` with `severity` `cost`, `action` `fix` (stop) and `monthly_cost`.
2. WHEN there is no CPU data for an instance, THE SYSTEM SHALL NOT report it.
3. WHEN a volume is `available` (not attached), THE SYSTEM SHALL store `ebs_unattached#<volume_id>` with `severity` `cost`, `action` `manual` and `monthly_cost` = size × price per GB-month of its type.
4. WHEN an Elastic IP has no association, THE SYSTEM SHALL store `eip_unused#<allocation_id>` with `severity` `cost`, `action` `manual` and `monthly_cost` = 0.005 USD × 730 h.
5. `monthly_cost` SHALL come from the static us-east-1 table in `guardian_shared/prices.py`; WHEN the type is not in the table, `monthly_cost` SHALL be null and `evidence.price_known` false.
6. Every check SHALL skip resources tagged `guardian:role = honeypot` (instances, volumes, Elastic IPs, buckets, security groups).

## Requirement 9: reliable scans
1. IF one check fails, THEN THE SYSTEM SHALL run the remaining checks and report the failed check in `errors` (details only in CloudWatch Logs; over HTTP only the check names).
2. WHEN a check ran without error AND an `open` scan finding of its type was not found again, THE SYSTEM SHALL set it to `fixed` with `resolved_by` `scan` (the problem was fixed outside Guardian). `pending` and `blocked` findings SHALL NOT change.
3. WHEN a check failed, THE SYSTEM SHALL NOT resolve findings of its type.
4. WHEN a finding is created, THE SYSTEM SHALL store a default plain-English `explanation` for its type, which the AI explainer may replace later.

## Requirement 10: read permissions
1. `Resource: "*"` SHALL be used only for `ec2:Describe*`, `s3:ListAllMyBuckets` and the actions AWS cannot restrict (`s3:GetAccountPublicAccessBlock`, `iam:GetAccountSummary`, `cloudwatch:GetMetricData`).
2. Bucket reads SHALL be limited to `arn:aws:s3:::*` and IAM user reads to `arn:aws:iam::<account>:user/*`.
3. THE role SHALL NOT have any write action other than `dynamodb:UpdateItem` on `Findings`.