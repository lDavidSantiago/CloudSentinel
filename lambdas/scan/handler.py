"""Account scanner Lambda.

Two kinds of caller (see "Agent tools" in .kiro/steering/tech.md):
- Function URL (dashboard): HTTP event with requestContext. Needs the x-guardian-secret header.
- Direct invoke (investigator agent, lambda:InvokeFunction): plain JSON event, authorized by IAM.
"""

import os

import boto3

from checks import check_sg_open_ssh
from guardian_shared.http import authorized, http_method, http_response, is_function_url, log
from guardian_shared.store import upsert_finding

CHECKS = [check_sg_open_ssh]

MAX_TOOL_ITEMS = 10
MAX_TEXT = 300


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
    if is_function_url(event):
        if not authorized(event, os.environ.get("GUARDIAN_SECRET", "")):
            return http_response(401, {"error": "unauthorized"})
        if http_method(event) != "POST":
            return http_response(405, {"error": "method not allowed"})
        try:
            summary = _scan()
        except Exception as err:  # noqa: BLE001 - never leak internals over HTTP
            log("error", "scan failed", error=str(err)[:MAX_TEXT])
            return http_response(500, {"error": "scan failed"})
        log("info", "scan", caller="function_url", results=summary["results"])
        return http_response(200, summary)

    # Direct invoke by the agent: return a small dict, errors as data.
    try:
        summary = _scan()
    except Exception as err:  # noqa: BLE001 - agent tools return errors as data
        log("error", "scan failed", error=str(err)[:MAX_TEXT])
        return {"error": str(err)[:MAX_TEXT]}
    log("info", "scan", caller="direct", results=summary["results"])
    return summary
