# Requirements: approval-fixer

> Status: planned, not built. From `KIRO-SPEC-PROMPTS.md` (Person 1). Review before running the tasks.

## Introduction
The `fix` Lambda is the only part of Guardian that changes AWS resources. It applies a fix only after a human approves it in the dashboard, and every automatic fix can be undone.

## Requirement 1: input
**User story:** As the account owner, I want one click to apply a safe fix I approved, and one click to undo it.

1. THE SYSTEM SHALL accept only `finding_id` (direct Fix button) or `action_id` (approving an agent proposal) through a Function URL `POST`.
2. THE SYSTEM SHALL look up the resource in DynamoDB itself and NEVER accept IPs, ARNs or IDs from the client.
3. WHEN the request has no valid secret header, THE SYSTEM SHALL respond `401` before doing anything.

## Requirement 2: fixes
1. WHEN the finding is `sg_open_ssh` or `sg_open_rdp`, THE SYSTEM SHALL revoke only the open ingress rule.
2. WHEN it is `s3_public`, THE SYSTEM SHALL call `PutPublicAccessBlock`.
3. WHEN it is `old_access_key`, THE SYSTEM SHALL deactivate (not delete) the key.
4. WHEN it is `ec2_idle`, THE SYSTEM SHALL stop (not terminate) the instance.
5. WHEN it is `honeypot_attacker`, THE SYSTEM SHALL add a deny rule for the IP to `HONEYPOT_NACL_ID` with a rule number from 1 to 50.
6. WHEN the finding's `action` is `manual`, THE SYSTEM SHALL refuse and point to the fix steps.

## Requirement 3: rejections
1. IF the IP is not a public IPv4 `/32`, is private or reserved, or is in `NEVER_BLOCK_IPS`, THEN THE SYSTEM SHALL refuse the block.
2. IF the resource is tagged `guardian:role = honeypot`, THEN THE SYSTEM SHALL refuse (except the honeypot NACL).
3. IF the finding is not `open` or `pending`, THEN THE SYSTEM SHALL refuse.
4. THE SYSTEM SHALL allocate NACL rule numbers atomically from `Counters` (`nacl_rules`) and never touch the default rules.

## Requirement 4: audit and undo
1. THE SYSTEM SHALL store an audit record: `approved_by`, `fixed_at`/`blocked_at`, what changed (rule, rule number).
2. THE SYSTEM SHALL set the finding to `fixed` or `blocked`, and a linked action to `done`.
3. WHEN the user asks to undo, THE SYSTEM SHALL revert the change and set the action to `undone` and the finding back to `open`.

## Requirement 5: least privilege
1. THE `fix` role SHALL only have the write actions above, on the narrowest resources possible (NACL actions only on `HONEYPOT_NACL_ID`), in `iam/fix-policy.json`.
