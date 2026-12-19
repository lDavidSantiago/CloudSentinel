"""findings Lambda: findings, score, pending actions and stats (read-only).

Two callers:
- Dashboard via Function URL (event has requestContext): needs x-guardian-secret,
  gets the full response.
- Investigator agent via lambda:InvokeFunction (plain JSON event with optional
  filters): already authorized by IAM, gets a small trimmed response.

Reads only with Query on the status-index GSI and GetItem on Counters. No Scan.
"""

import logging
import os
from datetime import datetime, timezone

import boto3
from boto3.dynamodb.conditions import Key

from guardian_findings import (
    ACTIVE_STATUSES,
    ALL_STATUSES,
    compute_score,
    compute_stats,
    matches_filters,
    sort_findings,
    to_json_safe,
    trim_for_agent,
    validate_agent_args,
)
from guardian_http import check_secret, http_method, is_http_event, json_response

logger = logging.getLogger()
logger.setLevel(logging.INFO)

STATUS_INDEX = "status-index"
DEFAULT_DAILY_AI_CALLS = 50

_dynamodb = None


def _resource():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb


def _query_by_status(table_name, status):
    table = _resource().Table(table_name)
    kwargs = {"IndexName": STATUS_INDEX, "KeyConditionExpression": Key("status").eq(status)}
    items = []
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            return items
        kwargs["ExclusiveStartKey"] = last_key


def _get_counter(counter_id):
    table = _resource().Table(os.environ["TABLE_COUNTERS"])
    return table.get_item(Key={"counter_id": counter_id}).get("Item")


def _daily_limit():
    try:
        return int(os.environ.get("DAILY_AI_CALLS", DEFAULT_DAILY_AI_CALLS))
    except ValueError:
        return DEFAULT_DAILY_AI_CALLS


def _load(statuses):
    """Read findings for the given statuses, pending actions and today's counters."""
    findings_table = os.environ["TABLE_FINDINGS"]
    findings = []
    for status in statuses:
        findings.extend(_query_by_status(findings_table, status))
    pending_actions = _query_by_status(os.environ["TABLE_PENDING_ACTIONS"], "pending")

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    stats = compute_stats(
        findings,
        len(pending_actions),
        _get_counter(f"ai_calls#{today}"),
        _get_counter(f"honeypot_stats#{today}"),
        _daily_limit(),
        statuses=statuses,
    )
    return findings, pending_actions, stats


def _handle_http(event):
    if not check_secret(event.get("headers"), os.environ.get("GUARDIAN_SECRET", "")):
        return json_response(401, {"error": "unauthorized"})
    if http_method(event) != "GET":
        return json_response(405, {"error": "method not allowed"})

    try:
        findings, pending_actions, stats = _load(ALL_STATUSES)
    except Exception:
        logger.exception("findings: failed to read DynamoDB")
        return json_response(500, {"error": "internal error"})

    pending_actions = sorted(pending_actions, key=lambda a: str(a.get("created_at") or ""))
    logger.info("findings: dashboard findings=%d pending_actions=%d", len(findings), len(pending_actions))
    return json_response(
        200,
        {
            "score": compute_score(findings),
            "findings": sort_findings(findings),
            "pending_actions": pending_actions,
            "stats": stats,
        },
    )


def _handle_agent(event):
    args, error = validate_agent_args(event)
    if error:
        return {"error": error}

    statuses = list(ACTIVE_STATUSES)
    if args.get("status") and args["status"] not in statuses:
        statuses.append(args["status"])

    try:
        findings, _, stats = _load(tuple(statuses))
    except Exception:
        logger.exception("findings: failed to read DynamoDB")
        return {"error": "internal error"}

    if "status" in args:
        candidates = findings
    else:
        candidates = [f for f in findings if f.get("status") in ACTIVE_STATUSES]
    matching = sort_findings([f for f in candidates if matches_filters(f, args)])
    selected = [trim_for_agent(f) for f in matching[: args["limit"]]]

    logger.info("findings: agent matching=%d returned=%d", len(matching), len(selected))
    return to_json_safe(
        {
            "score": compute_score(findings),
            "stats": stats,
            "total_matching": len(matching),
            "findings": selected,
            "untrusted": any(f.get("untrusted") for f in selected),
        }
    )


def handler(event, context):
    try:
        if is_http_event(event):
            return _handle_http(event)
        return _handle_agent(event)
    except Exception:
        logger.exception("findings: unexpected error")
        if is_http_event(event):
            return json_response(500, {"error": "internal error"})
        return {"error": "internal error"}
