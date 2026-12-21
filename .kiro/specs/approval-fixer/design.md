# Design Document

## Overview

`fix` is the only Lambda that changes AWS resources. This MVP closes SSH open to the internet (`sg_open_ssh`) and can undo it.

```
Dashboard ──POST {finding_id, operation} + x-guardian-secret──► Function URL ─► handler
   handler ─► GetItem Findings (resource = sg-id, status)
           ─► DescribeSecurityGroups (honeypot tag)  ─► DescribeSecurityGroupRules (live rules)
           ─► RevokeSecurityGroupIngress(SecurityGroupRuleIds)   | apply
              AuthorizeSecurityGroupIngress(saved rules)         | undo
           ─► UpdateItem Findings (conditional on status: status, remediation, audit)
Agent ──lambda:InvokeFunction──► rejected (fix is never a tool; no IAM grant either)
```

Pure logic (request validation, rule selection, manual steps, rule conversion) has no boto3. The handler only does I/O and routing.

## Architecture

### Caller detection
- `"requestContext" in event` → dashboard. Check the secret first, then the method.
- Otherwise → direct invoke. Return `{"error": "fix only accepts dashboard requests"}`. No role has `lambda:InvokeFunction` on `fix`; this is a second barrier.

### Request flow (apply)
1. Secret (401) → method POST (405) → parse body (`isBase64Encoded` supported, ≤ 2 KB) → `validate_request` (400). No AWS or DynamoDB call before this.
2. `GetItem` on `Findings` (consistent read). Missing → 404. `status` not in (`open`, `pending`) → 409 `{"error": "finding is <status>"}`.
3. `sg_id = item["resource"]`. Check it again with `^sg-[0-9a-f]{8,17}$` (defense in depth against a bad row).
4. Claim: `UpdateItem SET fix_lock = <uuid>, fix_lock_at = now` with `ConditionExpression #status IN (:open, :pending) AND (attribute_not_exists(fix_lock) OR fix_lock_at < now - 60 s)`. Failure → 409 `{"error": "finding changed, reload"}`. From here on, any early end (manual, 403, 404, error) releases the lock (`REMOVE` conditional on the token).
5. `DescribeSecurityGroups(GroupIds=[sg_id])`. `InvalidGroup.NotFound` → 404. Tag `guardian:role = honeypot` → 403.
6. `DescribeSecurityGroupRules(Filters=[group-id = sg_id])`, paginated; keep ingress rules (`IsEgress = false`).
7. `exposing = ssh_exposing_rules(rules)`; split into exact (`tcp`, 22–22) and broad.
   - Any broad → 409 `{"result": "manual", "manual_steps": manual_steps(sg_id, group_name, broad)}`. Nothing changed.
   - Exact only → `RevokeSecurityGroupIngress(GroupId, SecurityGroupRuleIds=[...])`.
   - None → nothing to revoke (already closed).
8. `UpdateItem` with `ConditionExpression fix_lock = :token`: `status = fixed`, `fixed_at`, `approved_by = "dashboard"`, `updated_at`, `remediation = {revoked_rules, applied_at}`, `audit = list_append(if_not_exists(audit, []), [entry])`, `REMOVE fix_lock, fix_lock_at`.
9. 200 `{"result": "fixed", "finding_id", "revoked_rules"}`.

Why a lock instead of a condition on `status` in the final write: with the old order (revoke, then write conditional on `status`), a second click or a scan that marked the finding `fixed` in between made the write fail after the rules were already gone, so undo had nothing to restore. The lock makes the second click fail before touching AWS, and the final write still saves the revoked rules. The final write can only fail if the run took longer than 60 s (Lambda timeout is 30 s); that case is logged as an error with the rule IDs.

### Request flow (undo)
1–5. Same as apply, but `status` must be `fixed` (checked on read and in the claim) and `remediation` must exist (409 otherwise).
6. For each saved rule: `AuthorizeSecurityGroupIngress(GroupId, IpPermissions=to_ip_permissions([rule]))`, one call per rule so a `InvalidPermission.Duplicate` on one does not skip the others (duplicate = already restored).
7. `UpdateItem` with `ConditionExpression fix_lock = :token`: `status = open`, `fixed_at = null`, `approved_by = null`, `updated_at`, `REMOVE remediation, fix_lock, fix_lock_at`, append audit entry.
8. 200 `{"result": "reopened", "finding_id", "restored_rules"}`.

### Dashboard (`frontend/`)
- `CONFIG.fixUrl` from `VITE_FIX_URL`. Empty → no buttons.
- `fixOperation(finding)` in `lib/findings.ts` (pure, tested with `node --test`): `apply` for `sg_open_ssh` with `action = fix` and `status` open/pending; `undo` for `sg_open_ssh` `fixed` by `approved_by = dashboard`; otherwise none.
- `runFix(findingId, operation)` in `lib/api.ts`: POST `{finding_id, operation}`; a 409 `manual` body is returned as a result, other errors are thrown with the Lambda's `error`.
- `FixControls` in `findings-panel.tsx`: `window.confirm`, then `runFix`; success reloads the findings; manual steps are rendered as React text.

## Components and Interfaces

### Shared `lambdas/shared/guardian_shared/sg_rules.py` (new, used by `scan` and `fix`)
- `SSH_PORT = 22`, `OPEN_CIDRS = ("0.0.0.0/0", "::/0")`, `HONEYPOT_TAG`.
- `is_honeypot(tags) -> bool` (moved from `scan/checks.py`).
- `covers_port(protocol, from_port, to_port, port) -> bool` (moved from `scan/checks.py`, `_covers_port`).
- `is_exact_port(protocol, from_port, to_port, port) -> bool`: `tcp`/`6` and `from_port == to_port == port`.

The scanner keeps `open_to_internet` (it reads `IpPermissions`) but uses these helpers. `sg_open_ssh_finding` sets `action = "fix"` if every exposure is exact port 22, else `"manual"`.

### `lambdas/fix/sg_fix.py` (pure, only used by `fix`)
- `validate_request(body) -> (finding_id, operation)` or raises `ValueError(<message>)`.
- `ssh_exposing_rules(rules) -> list[dict]`: from `DescribeSecurityGroupRules` items (`IpProtocol`, `FromPort`, `ToPort`, `CidrIpv4` / `CidrIpv6`) keep ingress rules that cover 22 from an open CIDR; return `{rule_id, protocol, from_port, to_port, cidr, description}`.
- `split_exact(exposing) -> (exact, broad)`.
- `manual_steps(sg_id, group_name, broad) -> list[str]`: plain English, at most 300 characters per step.
- `to_ip_permissions(saved_rules) -> list[dict]`: `IpRanges` for IPv4, `Ipv6Ranges` for IPv6, `Description` kept if present.
- `audit_entry(operation, sg_id, rules, now) -> dict`.

### `lambdas/fix/handler.py`
`handler`, `_parse_body(event)`, `_apply(item)`, `_undo(item)`, `_live_rules(ec2, sg_id)`, `_group(ec2, sg_id)`. Errors are mapped to HTTP codes through a small `FixError(status, body)` exception internal to the handler.

### Manual steps example
```json
[
  "Open the EC2 console, go to Security Groups and select web-sg (sg-0abc123).",
  "In Inbound rules, rule sgr-0def456 allows all traffic from 0.0.0.0/0. That includes SSH (port 22).",
  "Edit that rule: change the source from 0.0.0.0/0 to your own IP (My IP), or split it so port 22 is not open to everyone.",
  "Save the rules and run a new scan in Guardian to confirm SSH is closed."
]
```

## Data Models

### Finding (fields written by `fix`)
```json
{
  "status": "fixed",
  "fixed_at": "2026-12-19T19:40:00Z",
  "approved_by": "dashboard",
  "updated_at": "2026-12-19T19:40:00Z",
  "remediation": {
    "applied_at": "2026-12-19T19:40:00Z",
    "revoked_rules": [
      {"rule_id": "sgr-0def456", "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0", "description": null}
    ]
  },
  "audit": [
    {"operation": "apply", "by": "dashboard", "at": "2026-12-19T19:40:00Z", "security_group": "sg-0abc123", "rules": ["sgr-0def456"]}
  ]
}
```
- `status` and `created_at` stay set, so the finding moves in `status-index` and the score goes up.
- The scanner already reopens a `fixed` finding if the rule comes back (`store.upsert_finding`), and keeps `remediation`/`audit` because it does not touch them.

### Infrastructure (`infra/template.yaml`)
- `FixLogGroup` (`/aws/lambda/<stack>-fix`, 14 days).
- `FixRole` (no managed policies), identical to `iam/fix-policy.json`:
  - `ReadSecurityGroups`: `ec2:DescribeSecurityGroups`, `ec2:DescribeSecurityGroupRules` on `*`.
  - `ChangeSshRules`: `ec2:RevokeSecurityGroupIngress`, `ec2:AuthorizeSecurityGroupIngress` on `arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}:security-group/*` and `.../security-group-rule/*`, `Condition: StringNotEquals: {ec2:ResourceTag/guardian:role: honeypot}`.
  - `ReadWriteFindings`: `dynamodb:GetItem`, `dynamodb:UpdateItem` on `${FindingsTable.Arn}`.
  - `WriteOwnLogs`: own log group only.
- `FixFunction` (`<stack>-fix`): `Timeout: 30`, env `TABLE_FINDINGS`, `GUARDIAN_SECRET`; Function URL `AuthType: NONE`, CORS `AllowMethods: [POST]`, `AllowHeaders: [content-type, x-guardian-secret]`, `MaxAge: 300`.
- Output `FixFunctionUrl` only (no ARN output: nothing should invoke it but the Function URL).

## Error Handling

| Case | HTTP | Body |
|---|---|---|
| Missing/wrong secret, empty env | 401 | `{"error": "unauthorized"}` |
| Method not POST | 405 | `{"error": "method not allowed"}` |
| Bad JSON, unknown key, bad `action_id`/`finding_id`/`operation`, > 2 KB | 400 | `{"error": "<reason>"}` |
| Proposal not found | 404 | `{"error": "proposal not found"}` |
| Proposal not pending, not applicable, or rules changed since the check | 409 | `{"error": "..."}` |
| Honeypot security group | 403 | `{"error": "protected resource"}` |
| Finding or security group not found | 404 | `{"error": "..."}` |
| Wrong status, no remediation, race on write | 409 | `{"error": "..."}` |
| Broad rule (manual fix) | 409 | `{"result": "manual", "finding_id", "manual_steps"}` |
| AWS/DynamoDB failure | 500 | `{"error": "fix failed"}` |
| Direct invoke | n/a | `{"error": "fix only accepts dashboard requests"}` |

## Testing Strategy

`tests/test_fix.py` (moto 5.2.7 supports `DescribeSecurityGroupRules` and revoke by `SecurityGroupRuleIds`; checked):
- Pure: `validate_request` (valid, unknown key, `action_id`, bad id, bad operation), `ssh_exposing_rules` (IPv4, IPv6, `-1`, range, private CIDR ignored, egress ignored), `split_exact`, `manual_steps`, `to_ip_permissions`.
- Handler with moto (VPC, security group, `Findings` table with `status-index`):
  - 401 (no secret, wrong secret, empty env), 405, 400 cases, direct invoke rejected, 404 finding, 404 group deleted.
  - Apply: only the 22 rules are revoked, 443 stays; finding `fixed` with `remediation`, `audit`, `approved_by = dashboard`; `pending` is accepted; `fixed` → 409.
  - Already closed: finding `fixed` with empty `revoked_rules`.
  - Manual: `-1` or 20–25 from `0.0.0.0/0` → 409 `manual`, rules unchanged, status unchanged.
  - Honeypot tag → 403, rules unchanged.
  - Undo: rules recreated (same CIDR and description), finding `open`, `remediation` removed, second audit entry; undo on `open` → 409.
  - Response has only `Content-Type` (no CORS headers).
- Scanner: `action` `manual` for `-1`/range rules, `fix` for exact 22.
- IAM: `iam/fix-policy.json` equals `FixRole`; follows `security.md` rules; write actions only on security groups with the honeypot condition; no `lambda:`, `iam:`, `ssm:`; investigate has no access to `fix`.

## Chat approval (Requirement 11)

```
user: "close SSH on web-sg" -> agent -> propose_fix (agent_tools, Describe only)
   live check OK -> PendingActions {plan: {rule_ids, steps}}, finding -> pending
   tool result {action_id, status: waiting_approval, steps} -> chat shows the steps + Approve
Approve -> POST {action_id} -> fix: load proposal -> same apply path, rule IDs must equal plan
   -> proposal approved (decided_by dashboard, applied_rules) -> chat shows the summary
```

- `agent_tools` has no `SharedLayer` (other stack), so the live rule test is repeated there in a few lines. The fix Lambda stays the authority: it checks the live rules again against the plan.
- The chat reads the proposal from the `propose_fix` tool trace (`proposalOf` in `frontend/src/lib/stream.ts`); there is no new stream event type. `agent/guardian/stream.py` now emits `json` tool content as JSON text so the browser can parse it.
