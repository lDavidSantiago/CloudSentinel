"""findings Lambda: findings, score, pending actions and stats (read-only).

Two kinds of caller (see "Agent tools" in .kiro/steering/tech.md):
- Function URL (dashboard): GET with x-guardian-secret. Full response.
- Direct invoke (investigator agent): optional filters, small trimmed response,
  honeypot data marked untrusted, errors as data.

Reads only with Query on the status-index GSI and GetItem on Counters. No Scan.
"""

import os
from datetime import datetime, timezone

import boto3
from boto3.dynamodb.conditions import Key

from agent_view import matches, trim, validate_args
from guardian_shared.findings import ACTIVE_STATUSES, STATUSES
from guardian_shared.http import authorized, http_method, http_response, is_function_url, log, to_json_safe
from guardian_shared.score import compute_score, compute_stats, sort_findings

STATUS_INDEX = "status-index"
DEFAULT_DAILY_AI_CALLS = 50


def _query_by_status(table, status: str) -> list:
    kwargs = {"IndexName": STATUS_INDEX, "KeyConditionExpression": Key("status").eq(status)}
    items = []
    while True:
        resp = table.query(**kwargs)
        items.extend(resp.get("Items", []))
        if "LastEvaluatedKey" not in resp:
            return items
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _daily_limit() -> int:
    try:
        return int(os.environ.get("DAILY_AI_CALLS", DEFAULT_DAILY_AI_CALLS))
    except ValueError:
        return DEFAULT_DAILY_AI_CALLS


def _load(statuses):
    """Findings for `statuses`, pending actions and today's counters."""
    ddb = boto3.resource("dynamodb")
    findings_table = ddb.Table(os.environ["TABLE_FINDINGS"])
    findings = [f for s in statuses for f in _query_by_status(findings_table, s)]
    pending = _query_by_status(ddb.Table(os.environ["TABLE_PENDING_ACTIONS"]), "pending")

    counters = ddb.Table(os.environ["TABLE_COUNTERS"])
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    ai_calls = counters.get_item(Key={"counter_id": f"ai_calls#{today}"}).get("Item")
    honeypot = counters.get_item(Key={"counter_id": f"honeypot_stats#{today}"}).get("Item")

    stats = compute_stats(findings, len(pending), ai_calls, honeypot, _daily_limit(), statuses=statuses)
    return findings, pending, stats


def _dashboard(event) -> dict:
    if not authorized(event, os.environ.get("GUARDIAN_SECRET", "")):
        return http_response(401, {"error": "unauthorized"})
    if http_method(event) != "GET":
        return http_response(405, {"error": "method not allowed"})
    try:
        findings, pending, stats = _load(STATUSES)
    except Exception as err:  # noqa: BLE001 - never leak internals over HTTP
        log("error", "findings failed", error=str(err)[:300])
        return http_response(500, {"error": "internal error"})

    log("info", "findings", caller="function_url", findings=len(findings), pending_actions=len(pending))
    return http_response(200, {
        "score": compute_score(findings),
        "findings": sort_findings(findings),
        "pending_actions": sorted(pending, key=lambda a: str(a.get("created_at") or "")),
        "stats": stats,
    })


def _agent(event) -> dict:
    args, error = validate_args(event)
    if error:
        return {"error": error}

    # open + pending are always read (score and stats need them).
    statuses = tuple(ACTIVE_STATUSES) + tuple(
        s for s in (args.get("status"),) if s and s not in ACTIVE_STATUSES
    )
    try:
        findings, _, stats = _load(statuses)
    except Exception as err:  # noqa: BLE001 - agent tools return errors as data
        log("error", "findings failed", error=str(err)[:300])
        return {"error": "internal error"}

    candidates = findings if "status" in args else [f for f in findings if f.get("status") in ACTIVE_STATUSES]
    matching = sort_findings([f for f in candidates if matches(f, args)])
    selected = [trim(f) for f in matching[: args["limit"]]]

    log("info", "findings", caller="direct", matching=len(matching), returned=len(selected))
    return to_json_safe({
        "score": compute_score(findings),
        "stats": stats,
        "total_matching": len(matching),
        "findings": selected,
        "untrusted": any(f.get("untrusted") for f in selected),
    })


def handler(event, context):
    if is_function_url(event):
        return _dashboard(event)
    return _agent(event)
