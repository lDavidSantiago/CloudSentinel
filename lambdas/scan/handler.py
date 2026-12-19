"""Account scanner Lambda.

Two kinds of caller (see "Agent tools" in .kiro/steering/tech.md):
- Function URL (dashboard): HTTP event with requestContext. Needs the x-guardian-secret header.
- Direct invoke (investigator agent, lambda:InvokeFunction): plain JSON event, authorized by IAM.
"""

import hmac
import json
import os

import boto3

from checks import check_sg_open_ssh
from guardian_shared.store import upsert_finding

CHECKS = [check_sg_open_ssh]

MAX_TOOL_ITEMS = 10
MAX_TEXT = 300

HTTP_HEADERS = {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "content-type,x-guardian-secret",
    "Access-Control-Allow-Methods": "POST",
}


def _is_function_url(event) -> bool:
    return isinstance(event, dict) and "requestContext" in event


def _authorized(event: dict) -> bool:
    """Constant-time check of x-guardian-secret. Fails closed if the secret is not set."""
    expected = os.environ.get("GUARDIAN_SECRET", "")
    headers = {str(k).lower(): v for k, v in (event.get("headers") or {}).items()}
    provided = headers.get("x-guardian-secret") or ""
    if not expected or not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _http(status: int, body: dict) -> dict:
    return {"statusCode": status, "headers": HTTP_HEADERS, "body": json.dumps(body, default=str)}


def run_scan(clients: dict, table) -> dict:
    """Run every check, store the findings and return a small summary."""
    results = {}
    findings = []
    for check in CHECKS:
        for finding in check(clients):
            outcome = upsert_finding(table, finding)
            results[outcome] = results.get(outcome, 0) + 1
            findings.append(
                {
                    "finding_id": finding["finding_id"],
                    "type": finding["type"],
                    "resource_name": (finding.get("resource_name") or "")[:MAX_TEXT],
                    "severity": finding["severity"],
                    "result": outcome,
                }
            )
    return {
        "count": len(findings),
        "results": results,
        "findings": findings[:MAX_TOOL_ITEMS],
        "truncated": len(findings) > MAX_TOOL_ITEMS,
    }


def _scan() -> dict:
    clients = {"ec2": boto3.client("ec2")}
    table = boto3.resource("dynamodb").Table(os.environ["TABLE_FINDINGS"])
    return run_scan(clients, table)


def handler(event, context):
    if _is_function_url(event):
        method = event["requestContext"].get("http", {}).get("method", "")
        if not _authorized(event):
            return _http(401, {"error": "unauthorized"})
        if method != "POST":
            return _http(405, {"error": "method not allowed"})
        try:
            summary = _scan()
        except Exception as err:  # noqa: BLE001 - never leak internals over HTTP
            print(json.dumps({"level": "error", "msg": "scan failed", "error": str(err)[:MAX_TEXT]}))
            return _http(500, {"error": "scan failed"})
        print(json.dumps({"level": "info", "caller": "function_url", "results": summary["results"]}))
        return _http(200, summary)

    # Direct invoke by the agent: return a small dict, errors as data.
    try:
        summary = _scan()
    except Exception as err:  # noqa: BLE001 - agent tools return errors as data
        print(json.dumps({"level": "error", "msg": "scan failed", "error": str(err)[:MAX_TEXT]}))
        return {"error": str(err)[:MAX_TEXT]}
    print(json.dumps({"level": "info", "caller": "direct", "results": summary["results"]}))
    return summary
