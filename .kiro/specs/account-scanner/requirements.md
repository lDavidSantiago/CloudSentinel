# Requirements: account-scanner (MVP, issue #1)

## Introduction
The `scan` Lambda reads the AWS account and stores in the `Findings` table every security group that leaves SSH open to the whole internet. This MVP covers only the `sg_open_ssh` check. The other checks (`sg_open_rdp`, `s3_public`, `root_no_mfa`, `old_access_key`, `ec2_idle`, `ebs_unattached`, `eip_unused`) are added later with the `add-scanner-check` skill.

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
1. THE `scan` role SHALL have only `ec2:DescribeSecurityGroups` (Resource `*`, AWS does not allow restricting it), `dynamodb:UpdateItem` on the `Findings` ARN, and `logs:CreateLogStream`/`logs:PutLogEvents` on its own log group.
2. THE `scan` role SHALL NOT have managed policies (no `SecurityAudit`, no `AWSLambdaBasicExecutionRole`).
3. `iam/scan-policy.json` SHALL match the policy of `ScanRole` in `infra/template.yaml`.
