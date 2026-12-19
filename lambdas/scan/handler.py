"""Account scanner Lambda.

Two kinds of caller (see "Agent tools" in .kiro/steering/tech.md):
- Function URL (dashboard): HTTP event with requestContext. Needs the x-guardian-secret header.
- Direct invoke (investigator agent, lambda:InvokeFunction): plain JSON event, authorized by IAM.
"""

import os

import boto3

from checks import CHECKS, DEFAULT_KEY_AGE_DAYS
from guardian_shared.findings import utc_now
from guardian_shared.http import authorized, http_method, http_response, is_function_url, log
from guardian_shared.store import open_scan_finding_ids, resolve_finding, upsert_finding

MAX_TOOL_ITEMS = 10
MAX_TEXT = 300


def _key_age_days() -> int:
    try:
        return max(0, int(os.environ.get("KEY_AGE_DAYS", DEFAULT_KEY_AGE_DAYS)))
    except ValueError:
        return DEFAULT_KEY_AGE_DAYS


def run_scan(clients: dict, table, checks=None) -> dict:
    """Run every check, store the findings and return a small summary.

    A check that fails is reported in `errors` and does not stop the others. Open findings of a
    check that ran fine but did not find them again are marked fixed (fixed outside Guardian).
    """
    checks = CHECKS if checks is None else checks
    results = {}
    findings = []
    errors = {}
    seen = set()
    completed_types = []

    for finding_type, check in checks:
        try:
            found = check(clients)
        except Exception as err:  # noqa: BLE001 - one broken check must not hide the others
            errors[finding_type] = str(err)[:MAX_TEXT]
            log("error", "check failed", check=finding_type, error=str(err)[:MAX_TEXT])
            continue
        completed_types.append(finding_type)
        for finding in found:
            outcome = upsert_finding(table, finding)
            seen.add(finding["finding_id"])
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

    resolved = 0
    if completed_types:
        now = utc_now()
        for finding_id in open_scan_finding_ids(table, completed_types) - seen:
            resolved += resolve_finding(table, finding_id, now)
    if resolved:
        results["resolved"] = resolved

    return {
        "count": len(findings),
        "results": results,
        "errors": errors,
        "findings": findings[:MAX_TOOL_ITEMS],
        "truncated": len(findings) > MAX_TOOL_ITEMS,
    }


def _clients() -> dict:
    return {
        "ec2": boto3.client("ec2"),
        "s3": boto3.client("s3"),
        "s3control": boto3.client("s3control"),
        "iam": boto3.client("iam"),
        "cloudwatch": boto3.client("cloudwatch"),
        # GetCallerIdentity needs no IAM permission.
        "account_id": boto3.client("sts").get_caller_identity()["Account"],
        "key_age_days": _key_age_days(),
    }


def _scan() -> dict:
    table = boto3.resource("dynamodb").Table(os.environ["TABLE_FINDINGS"])
    return run_scan(_clients(), table)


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
        log("info", "scan", caller="function_url", results=summary["results"], errors=list(summary["errors"]))
        # Over HTTP only the names of the failed checks; the details stay in CloudWatch Logs.
        return http_response(200, {**summary, "errors": sorted(summary["errors"])})

    # Direct invoke by the agent: return a small dict, errors as data.
    try:
        summary = _scan()
    except Exception as err:  # noqa: BLE001 - agent tools return errors as data
        log("error", "scan failed", error=str(err)[:MAX_TEXT])
        return {"error": str(err)[:MAX_TEXT]}
    log("info", "scan", caller="direct", results=summary["results"], errors=list(summary["errors"]))
    return summary
