# Requirements Document

## Introduction

The `fix` Lambda applies a fix only after a human approves it in the dashboard. It is the only Guardian Lambda with write permissions on AWS resources (`security.md`).

This MVP covers only `sg_open_ssh`: it closes SSH (port 22) open to the internet by revoking the exact inbound rules, and it can undo that. The other fixes (`sg_open_rdp`, `s3_public`, `old_access_key`, `ec2_idle`, `honeypot_attacker` NACL block) are added later. Approval of an agent proposal by `action_id` (Requirement 11) is supported for `sg_open_ssh`.

It has one caller: the **dashboard**, through a Function URL (HTTP POST) protected by the `x-guardian-secret` header. `fix` is **never** a tool of the investigator agent, so direct invokes are rejected.

When SSH is open through a rule that also opens other ports ("all traffic" or a port range wider than 22), revoking it would break more than SSH. In that case the Lambda changes nothing and returns plain-English manual steps.

## Requirements

### Requirement 1: Request

**User Story:** As the account owner, I want to approve a fix by its finding only, so that nobody can make Guardian change a resource it did not find.

#### Acceptance Criteria

1. WHEN the dashboard sends a POST with body `{"finding_id": "<id>", "operation": "apply" | "undo"}`, THE SYSTEM SHALL process it. `operation` is optional and defaults to `apply`.
2. THE SYSTEM SHALL accept only the keys `finding_id` and `operation`. IF the body has any other key, THEN THE SYSTEM SHALL respond 400 without reading DynamoDB.
3. IF the body has `action_id`, THEN it SHALL be the only key and match `^act-[0-9a-f]{8}$`, or THE SYSTEM SHALL respond 400 (see Requirement 11).
4. IF `finding_id` does not match `^sg_open_ssh#sg-[0-9a-f]{8,17}$`, THEN THE SYSTEM SHALL respond 400 without reading DynamoDB.
5. IF the body is not a JSON object, is larger than 2 KB, or `operation` is not `apply` or `undo`, THEN THE SYSTEM SHALL respond 400.
6. THE SYSTEM SHALL read the security group ID from the `resource` field of the finding in DynamoDB, never from the request.
7. IF the finding does not exist, THEN THE SYSTEM SHALL respond 404.

### Requirement 2: Authentication and caller

**User Story:** As the account owner, I want only the dashboard to trigger fixes, so that neither strangers nor the AI agent can change my account.

#### Acceptance Criteria

1. WHEN an HTTP request has no `x-guardian-secret` header or a wrong value, THE SYSTEM SHALL respond 401 without reading DynamoDB or AWS.
2. THE SYSTEM SHALL compare the secret in constant time (`hmac.compare_digest`).
3. WHEN `GUARDIAN_SECRET` is empty or missing, THE SYSTEM SHALL reject every HTTP request with 401 (fail closed).
4. WHEN an authorized request uses a method other than POST, THE SYSTEM SHALL respond 405.
5. WHEN the Lambda is invoked directly (event without `requestContext`), THE SYSTEM SHALL return `{"error": "fix only accepts dashboard requests"}` and change nothing.
6. THE SYSTEM SHALL never log or return the secret.

### Requirement 3: Apply (close SSH)

**User Story:** As the account owner, I want one click to close SSH open to the internet, so that attackers can no longer try to log in.

#### Acceptance Criteria

1. WHEN `operation` is `apply`, THE SYSTEM SHALL require the finding `status` to be `open` or `pending`. IF it is not, THEN THE SYSTEM SHALL respond 409 and change nothing.
2. THE SYSTEM SHALL read the live inbound rules of the security group from AWS (`DescribeSecurityGroupRules`) instead of trusting the stored `evidence`.
3. THE SYSTEM SHALL select as exposing rules the inbound rules that cover TCP port 22 from `0.0.0.0/0` or `::/0`, with the same matching as the scanner (protocol `-1` and port ranges included).
4. WHEN every exposing rule is exactly TCP port 22 (`FromPort` = `ToPort` = 22), THE SYSTEM SHALL revoke exactly those rules by `SecurityGroupRuleId` and no other rule.
5. WHEN the revoke succeeds, THE SYSTEM SHALL set on the finding: `status` `fixed`, `fixed_at` (ISO 8601 UTC), `approved_by` `dashboard`, `updated_at`, and `remediation` with the revoked rules (`rule_id`, `protocol`, `from_port`, `to_port`, `cidr`, `description`).
6. WHEN no exposing rule exists anymore (already closed outside Guardian), THE SYSTEM SHALL mark the finding `fixed` with an empty `remediation.revoked_rules`.
7. THE SYSTEM SHALL respond 200 with `{"result": "fixed", "finding_id", "revoked_rules"}`.

### Requirement 4: Manual fix

**User Story:** As the account owner, I want clear steps when Guardian cannot close SSH safely by itself, so that I can do it without breaking other access.

#### Acceptance Criteria

1. WHEN any exposing rule is not exactly TCP port 22 (protocol `-1`, or a port range wider than 22), THE SYSTEM SHALL NOT revoke any rule (all or nothing) and SHALL NOT change the finding `status`.
2. IN that case THE SYSTEM SHALL respond 409 with `{"result": "manual", "finding_id", "manual_steps": [...]}`: plain-English steps that name the security group and each broad rule, and explain how to remove `0.0.0.0/0` / `::/0` for port 22 without closing the other ports.
3. WHEN the scanner finds SSH open only through exact TCP port 22 rules, THE SYSTEM SHALL store the finding with `action` `fix`; WHEN any exposing rule is broader, it SHALL store `action` `manual`, so the dashboard knows before the click.

### Requirement 5: Undo

**User Story:** As the account owner, I want to undo a fix, so that I can recover access if closing SSH broke something.

#### Acceptance Criteria

1. WHEN `operation` is `undo`, THE SYSTEM SHALL require the finding `status` to be `fixed` and to have `remediation`. IF not, THEN THE SYSTEM SHALL respond 409 and change nothing.
2. THE SYSTEM SHALL recreate only the rules stored in `remediation.revoked_rules`, with `AuthorizeSecurityGroupIngress`, keeping protocol, ports, CIDR and description.
3. WHEN a rule already exists (`InvalidPermission.Duplicate`), THE SYSTEM SHALL treat it as restored.
4. WHEN the restore succeeds, THE SYSTEM SHALL set `status` `open`, `fixed_at` and `approved_by` to null, `updated_at`, and remove `remediation`.
5. THE SYSTEM SHALL respond 200 with `{"result": "reopened", "finding_id", "restored_rules"}`.

### Requirement 6: Audit

**User Story:** As the account owner, I want a record of every change Guardian made, so that I know who changed what and when.

#### Acceptance Criteria

1. WHEN an apply or undo changes AWS, THE SYSTEM SHALL append to the finding's `audit` list an entry `{operation, by: "dashboard", at, security_group, rules}`.
2. THE SYSTEM SHALL lock the finding before changing AWS with a conditional `UpdateItem` (`status` is the expected one AND there is no `fix_lock`, or it is older than 60 seconds), so two clicks at once cannot both change the security group. The second click gets 409 `{"error": "finding changed, reload"}`.
3. THE final write SHALL be conditional on holding the lock (not on `status`), so the revoked rules are saved for undo even if the scanner marked the finding `fixed` meanwhile. It SHALL remove the lock. WHEN the request ends without the final write (manual, 403, 404, error), THE SYSTEM SHALL release the lock.
4. THE SYSTEM SHALL log one JSON line per operation with `finding_id`, `operation`, `result` and rule IDs.

### Requirement 7: Protected resources

**User Story:** As the Guardian team, I want the honeypot to stay untouched, so that the demo keeps collecting real attacks.

#### Acceptance Criteria

1. WHEN the security group has the tag `guardian:role = honeypot`, THE SYSTEM SHALL respond 403 `{"error": "protected resource"}` and change nothing.
2. THE IAM role SHALL also deny the change through a condition on `ec2:ResourceTag/guardian:role`, so the honeypot is protected even if the code fails.
3. IF the security group no longer exists, THEN THE SYSTEM SHALL respond 404 `{"error": "security group not found"}` and change nothing.

### Requirement 8: Errors

#### Acceptance Criteria

1. IF AWS or DynamoDB fails, THEN THE SYSTEM SHALL respond 500 `{"error": "fix failed"}` without internal details, and log the details (at most 300 characters).
2. THE SYSTEM SHALL respond in JSON with `Content-Type: application/json` and no CORS headers (CORS lives on the Function URL).

### Requirement 9: Least privilege and infrastructure

**User Story:** As the security owner, I want the only Lambda that can change AWS to have the smallest possible permissions.

#### Acceptance Criteria

1. THE `fix` role SHALL allow only:
   - `ec2:DescribeSecurityGroups`, `ec2:DescribeSecurityGroupRules` on `*` (AWS does not allow restricting them).
   - `ec2:RevokeSecurityGroupIngress`, `ec2:AuthorizeSecurityGroupIngress` on `security-group/*` and `security-group-rule/*` of this account and region, with `StringNotEquals ec2:ResourceTag/guardian:role = honeypot`.
   - `dynamodb:GetItem`, `dynamodb:UpdateItem` on the `Findings` table.
   - `logs:CreateLogStream`, `logs:PutLogEvents` on its own log group.
2. THE role SHALL NOT have managed policies, wildcard actions, or `lambda:`, `iam:`, `ssm:` actions.
3. `iam/fix-policy.json` SHALL match the policy of `FixRole` in `infra/template.yaml`.
4. THE Lambda (`<stack>-fix`, arm64, `SharedLayer`), its log group and its Function URL (`AuthType: NONE`, CORS POST with `x-guardian-secret`) SHALL be in `infra/template.yaml`, with env `TABLE_FINDINGS`, `TABLE_PENDING_ACTIONS` and `GUARDIAN_SECRET`. THE role MAY `GetItem`/`UpdateItem` on `PendingActions` only to approve proposals.
5. THE template SHALL output `FixFunctionUrl` but SHALL NOT give its ARN to the investigator role.

### Requirement 10: Dashboard buttons

**User Story:** As the account owner, I want a button on the finding card, so that approving a fix is one click plus a confirmation.

#### Acceptance Criteria

1. WHEN `VITE_FIX_URL` is set and a `sg_open_ssh` finding has `action` `fix` and `status` `open` or `pending`, THE dashboard SHALL show "Close SSH".
2. WHEN a `sg_open_ssh` finding is `fixed` with `approved_by` `dashboard`, THE dashboard SHALL show "Undo fix". Findings closed outside Guardian have nothing to restore and show no button.
3. THE dashboard SHALL ask for confirmation before calling the fix Lambda and SHALL send only `finding_id` and `operation`.
4. WHEN the answer is `manual`, THE dashboard SHALL show the manual steps as plain text (never as HTML). On success it SHALL reload the findings so the score updates.

### Requirement 11: Approve an agent proposal in the chat

**User Story:** As the account owner, I want to ask the agent to close SSH, see exactly what it will change, and approve it with one button in the chat, so that the AI checks the work but only I decide.

#### Acceptance Criteria

1. WHEN the agent calls `propose_fix` on an open `sg_open_ssh` finding with `action` `fix`, THE tool SHALL read the live security group (Describe only) and SHALL refuse with an error, writing nothing, IF it is the honeypot, IF a rule that opens SSH also opens other ports, IF SSH is no longer open to the internet, or IF the finding type is not `sg_open_ssh`.
2. OTHERWISE THE tool SHALL save `plan` (`rule_ids` + plain-English `steps`) in `PendingActions`, set the finding to `pending`, and return `action_id`, `status: waiting_approval` and `steps`. Nothing changes in AWS.
3. WHEN a `propose_fix` result has `steps`, THE chat SHALL show "Waiting on your approval", the numbered steps and an Approve button under the tool trace.
4. WHEN Approve is pressed, THE dashboard SHALL POST only `{"action_id"}`. THE fix Lambda SHALL load the proposal (404 if missing, 409 if not `pending` or without a `sg_open_ssh` finding and rule IDs) and apply it like `apply` (same lock, honeypot and broad-rule checks).
5. IF the exact SSH rules on the group are not the planned `rule_ids`, THEN THE fix Lambda SHALL respond 409 and change nothing.
6. ON success THE fix Lambda SHALL mark the proposal `approved` (`decided_at`, `decided_by: dashboard`, `applied_rules`) and THE chat SHALL show a short summary of the removed rules. Undo stays on the findings panel.
