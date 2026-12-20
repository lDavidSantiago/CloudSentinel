"""fix Lambda: applies a fix a human approved in the dashboard (MVP: close SSH, sg_open_ssh).

The only Guardian Lambda with write permissions on AWS. Rules (security.md):
- Only the dashboard calls it (Function URL + x-guardian-secret). It is never an agent tool,
  so direct invokes are rejected.
- The request carries only finding_id (+ operation), or the action_id of an agent proposal
  (PendingActions). The security group always comes from DynamoDB.
- The finding is locked (fix_lock) before AWS changes, so two clicks can't both change it.
- Only reversible changes: revoke exact TCP 22 rules, which `undo` recreates.
- Rules that also open other ports are not touched: the answer is manual steps.
- The honeypot (tag guardian:role = honeypot) is never modified.
"""

import base64
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError

from guardian_shared.findings import utc_now
from guardian_shared.http import authorized, http_method, http_response, is_function_url, log
from guardian_shared.sg_rules import is_honeypot
from sg_fix import (
    APPROVED_BY,
    FINDING_ID_RE,
    SG_ID_RE,
    audit_entry,
    manual_steps,
    saved_rule,
    split_exact,
    ssh_exposing_rules,
    to_ip_permissions,
    validate_request,
)

MAX_BODY = 2048
MAX_TEXT = 300
# A claim older than this belongs to a crashed run (the Lambda timeout is 30 s) and can be taken.
LOCK_SECONDS = 60


class FixError(Exception):
    """Ends the request with this HTTP status and body."""

    def __init__(self, status: int, body: dict):
        super().__init__(body.get("error") or body.get("result"))
        self.status = status
        self.body = body


def _error_code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def _parse_body(event: dict) -> dict:
    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        try:
            raw = base64.b64decode(raw, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as err:
            raise FixError(400, {"error": "body must be a JSON object"}) from err
    if len(raw) > MAX_BODY:
        raise FixError(400, {"error": "body too large"})
    try:
        return json.loads(raw)
    except ValueError as err:
        raise FixError(400, {"error": "body must be a JSON object"}) from err


def _load_finding(table, finding_id: str, allowed_statuses: tuple) -> dict:
    item = table.get_item(Key={"finding_id": finding_id}, ConsistentRead=True).get("Item")
    if not item:
        raise FixError(404, {"error": "finding not found"})
    if item.get("status") not in allowed_statuses:
        raise FixError(409, {"error": f"finding is {item.get('status')}"})
    sg_id = item.get("resource")
    if not isinstance(sg_id, str) or not SG_ID_RE.match(sg_id):
        raise FixError(409, {"error": "finding has an invalid resource"})
    return item


def _group(ec2, sg_id: str) -> dict:
    """The security group, or 404 if gone / 403 if it is the honeypot."""
    try:
        groups = ec2.describe_security_groups(GroupIds=[sg_id]).get("SecurityGroups", [])
    except ClientError as err:
        if _error_code(err) in ("InvalidGroup.NotFound", "InvalidGroupId.NotFound", "InvalidGroupId.Malformed"):
            raise FixError(404, {"error": "security group not found"}) from err
        raise
    if not groups:
        raise FixError(404, {"error": "security group not found"})
    group = groups[0]
    if is_honeypot(group.get("Tags")):
        raise FixError(403, {"error": "protected resource"})
    return group


def _live_rules(ec2, sg_id: str) -> list:
    rules = []
    paginator = ec2.get_paginator("describe_security_group_rules")
    for page in paginator.paginate(Filters=[{"Name": "group-id", "Values": [sg_id]}]):
        rules.extend(page.get("SecurityGroupRules", []))
    return rules


def _claim(table, finding_id: str, allowed_statuses: tuple) -> str:
    """Lock the finding before touching AWS, so two clicks can't both change the security group.
    Returns the lock token; the final write only succeeds while this token holds the lock."""
    token = uuid.uuid4().hex
    now = datetime.now(timezone.utc)
    stale = (now - timedelta(seconds=LOCK_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    names = {"#status": "status"}
    values = {":token": token, ":now": now.strftime("%Y-%m-%dT%H:%M:%SZ"), ":stale": stale}
    placeholders = []
    for i, status in enumerate(allowed_statuses):
        values[f":s{i}"] = status
        placeholders.append(f":s{i}")
    try:
        table.update_item(
            Key={"finding_id": finding_id},
            UpdateExpression="SET fix_lock = :token, fix_lock_at = :now",
            ConditionExpression=(
                f"#status IN ({', '.join(placeholders)})"
                " AND (attribute_not_exists(fix_lock) OR fix_lock_at < :stale)"
            ),
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
    except ClientError as err:
        if _error_code(err) != "ConditionalCheckFailedException":
            raise
        raise FixError(409, {"error": "finding changed, reload"}) from err
    return token


def _release(table, finding_id: str, token: str) -> None:
    """Drop our lock when the request ends without the final write (manual, 403, 404, errors)."""
    try:
        table.update_item(
            Key={"finding_id": finding_id},
            UpdateExpression="REMOVE fix_lock, fix_lock_at",
            ConditionExpression="fix_lock = :token",
            ExpressionAttributeValues={":token": token},
        )
    except ClientError as err:
        # Not ours anymore, or DynamoDB is down: the lock expires after LOCK_SECONDS anyway.
        log("warning", "fix could not release lock", finding_id=finding_id, error=_error_code(err))


def _lost_lock(err: ClientError, finding_id: str, operation: str, rule_ids: list):
    """The final write failed after AWS changed: only possible if our lock expired."""
    if _error_code(err) != "ConditionalCheckFailedException":
        raise err
    log("error", "fix lost its lock after changing AWS",
        finding_id=finding_id, operation=operation, rule_ids=rule_ids)
    raise FixError(409, {"error": "finding changed, reload"}) from err


APPLY_STATUSES = ("open", "pending")
UNDO_STATUSES = ("fixed",)


def _apply(table, ec2, item: dict, token: str, planned: list | None = None) -> dict:
    finding_id, sg_id = item["finding_id"], item["resource"]
    group = _group(ec2, sg_id)

    exact, broad = split_exact(ssh_exposing_rules(_live_rules(ec2, sg_id)))
    # An agent proposal showed the user which rules go; anything else would not be what they approved.
    if planned is not None and not broad and sorted(r["rule_id"] for r in exact) != sorted(planned):
        raise FixError(409, {"error": "the security group changed since Guardian checked it; ask again"})
    if broad:
        log("info", "fix", finding_id=finding_id, operation="apply", result="manual",
            rule_ids=[r["rule_id"] for r in broad])
        raise FixError(409, {
            "result": "manual",
            "finding_id": finding_id,
            "manual_steps": manual_steps(sg_id, group.get("GroupName"), broad),
        })

    rule_ids = [r["rule_id"] for r in exact]
    if rule_ids:
        ec2.revoke_security_group_ingress(GroupId=sg_id, SecurityGroupRuleIds=rule_ids)

    now = utc_now()
    revoked = [saved_rule(r) for r in exact]
    try:
        # Conditional on our lock only: the scanner may have marked the finding fixed meanwhile
        # (it saw SSH closed), and the revoked rules must still be saved for undo.
        table.update_item(
            Key={"finding_id": finding_id},
            UpdateExpression=(
                "SET #status = :fixed, fixed_at = :now, approved_by = :by, updated_at = :now,"
                " remediation = :remediation, audit = list_append(if_not_exists(audit, :empty), :entry)"
                " REMOVE fix_lock, fix_lock_at"
            ),
            ConditionExpression="fix_lock = :token",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":fixed": "fixed",
                ":token": token,
                ":now": now,
                ":by": APPROVED_BY,
                ":remediation": {"applied_at": now, "revoked_rules": revoked},
                ":empty": [],
                ":entry": [audit_entry("apply", sg_id, revoked, now)],
            },
        )
    except ClientError as err:
        _lost_lock(err, finding_id, "apply", rule_ids)

    log("info", "fix", finding_id=finding_id, operation="apply", result="fixed", rule_ids=rule_ids)
    return {"result": "fixed", "finding_id": finding_id, "revoked_rules": revoked}


def _undo(table, ec2, item: dict, token: str) -> dict:
    finding_id, sg_id = item["finding_id"], item["resource"]
    saved = (item.get("remediation") or {}).get("revoked_rules") or []
    if not saved:
        raise FixError(409, {"error": "nothing to undo"})
    _group(ec2, sg_id)

    try:
        permissions = [to_ip_permissions(rule) for rule in saved]
    except ValueError as err:
        raise FixError(409, {"error": "saved rule is not valid"}) from err

    for perms in permissions:
        try:
            ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=perms)
        except ClientError as err:
            # Duplicate = the rule is already there, so it counts as restored.
            if _error_code(err) != "InvalidPermission.Duplicate":
                raise

    now = utc_now()
    rule_ids = [r.get("rule_id") for r in saved]
    try:
        table.update_item(
            Key={"finding_id": finding_id},
            UpdateExpression=(
                "SET #status = :open, fixed_at = :null, approved_by = :null, updated_at = :now,"
                " audit = list_append(if_not_exists(audit, :empty), :entry)"
                " REMOVE remediation, fix_lock, fix_lock_at"
            ),
            ConditionExpression="fix_lock = :token",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":open": "open",
                ":token": token,
                ":null": None,
                ":now": now,
                ":empty": [],
                ":entry": [audit_entry("undo", sg_id, saved, now)],
            },
        )
    except ClientError as err:
        _lost_lock(err, finding_id, "undo", rule_ids)

    log("info", "fix", finding_id=finding_id, operation="undo", result="reopened", rule_ids=rule_ids)
    return {"result": "reopened", "finding_id": finding_id, "restored_rules": saved}


def _run(table, ec2, finding_id: str, operation: str, planned: list | None = None) -> dict:
    """Check the status, lock the finding, then change AWS and write the result."""
    statuses = APPLY_STATUSES if operation == "apply" else UNDO_STATUSES
    item = _load_finding(table, finding_id, statuses)
    token = _claim(table, finding_id, statuses)
    try:
        if operation == "apply":
            return _apply(table, ec2, item, token, planned)
        return _undo(table, ec2, item, token)
    except Exception:
        _release(table, finding_id, token)
        raise


def _load_proposal(actions, action_id: str) -> tuple[str, list]:
    """(finding_id, planned rule IDs) of a pending agent proposal."""
    item = actions.get_item(Key={"action_id": action_id}, ConsistentRead=True).get("Item")
    if not item:
        raise FixError(404, {"error": "proposal not found"})
    if item.get("status") != "pending":
        raise FixError(409, {"error": f"proposal is {item.get('status')}"})
    finding_id = item.get("finding_id")
    rule_ids = (item.get("plan") or {}).get("rule_ids")
    if not isinstance(finding_id, str) or not FINDING_ID_RE.match(finding_id) or not rule_ids:
        raise FixError(409, {"error": "Guardian can't apply this proposal"})
    return finding_id, list(rule_ids)


def _approve(actions, ec2, table, action_id: str) -> dict:
    finding_id, planned = _load_proposal(actions, action_id)
    result = _run(table, ec2, finding_id, "apply", planned)
    try:
        actions.update_item(
            Key={"action_id": action_id},
            UpdateExpression="SET #status = :approved, decided_at = :now, decided_by = :by, applied_rules = :rules",
            ConditionExpression="#status = :pending",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":approved": "approved", ":pending": "pending", ":now": utc_now(), ":by": APPROVED_BY,
                ":rules": [r["rule_id"] for r in result["revoked_rules"]],
            },
        )
    except ClientError as err:
        # AWS and the finding are already updated (that is the audit); only the proposal row is stale.
        log("warning", "fix could not mark proposal approved", action_id=action_id, error=_error_code(err))
    return {**result, "action_id": action_id, "security_group": finding_id.split("#", 1)[1]}


def handler(event, context):
    if not is_function_url(event):
        log("warning", "fix rejected a direct invoke")
        return {"error": "fix only accepts dashboard requests"}
    if not authorized(event, os.environ.get("GUARDIAN_SECRET", "")):
        return http_response(401, {"error": "unauthorized"})
    if http_method(event) != "POST":
        return http_response(405, {"error": "method not allowed"})

    try:
        try:
            finding_id, operation, action_id = validate_request(_parse_body(event))
        except ValueError as err:
            raise FixError(400, {"error": str(err)[:MAX_TEXT]}) from err
        ddb = boto3.resource("dynamodb")
        table = ddb.Table(os.environ["TABLE_FINDINGS"])
        ec2 = boto3.client("ec2")
        if action_id:
            actions = ddb.Table(os.environ["TABLE_PENDING_ACTIONS"])
            return http_response(200, _approve(actions, ec2, table, action_id))
        return http_response(200, _run(table, ec2, finding_id, operation))
    except FixError as err:
        return http_response(err.status, err.body)
    except Exception as err:  # noqa: BLE001 - never leak internals over HTTP
        log("error", "fix failed", error=str(err)[:MAX_TEXT])
        return http_response(500, {"error": "fix failed"})
