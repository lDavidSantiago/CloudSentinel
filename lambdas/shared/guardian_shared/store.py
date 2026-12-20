"""Write findings to the Findings table with UpdateItem (no PutItem, no Scan).

The only read is a Query on status-index to find open scan findings that disappeared."""

from botocore.exceptions import ClientError

from guardian_shared.findings import finding_title

# Statuses a scan may (re)set to "open". A "fixed" finding whose problem is still
# present is reopened. "pending" and "blocked" belong to a human/agent workflow and
# are never changed by a scan.
_REOPENABLE = ("open", "fixed")

_NEW_OR_REOPEN = (
    "SET #type = :type, title = :title, #source = :source, #resource = :resource,"
    " resource_name = :resource_name, severity = :severity, #action = :action,"
    " evidence = :evidence, updated_at = :now, #status = :open,"
    " created_at = if_not_exists(created_at, :now),"
    " monthly_cost = :monthly_cost,"
    " explanation = if_not_exists(explanation, :explanation),"
    " fixed_at = :null, approved_by = :null"
)

_REFRESH_ONLY = "SET evidence = :evidence, resource_name = :resource_name, title = :title, updated_at = :now"

_NAMES = {
    "#type": "type",
    "#source": "source",
    "#resource": "resource",
    "#action": "action",
    "#status": "status",
}


def upsert_finding(table, finding: dict) -> str:
    """Store a finding. Returns "created", "updated", "reopened" or "kept_<status>"."""
    key = {"finding_id": finding["finding_id"]}
    try:
        resp = table.update_item(
            Key=key,
            UpdateExpression=_NEW_OR_REOPEN,
            ConditionExpression="attribute_not_exists(finding_id) OR #status IN (:open, :fixed)",
            ExpressionAttributeNames=_NAMES,
            ExpressionAttributeValues={
                ":type": finding["type"],
                ":title": finding.get("title") or finding_title(finding["type"]),
                ":source": finding["source"],
                ":resource": finding["resource"],
                ":resource_name": finding["resource_name"],
                ":severity": finding["severity"],
                ":action": finding["action"],
                ":evidence": finding["evidence"],
                ":now": finding["updated_at"],
                ":monthly_cost": finding["monthly_cost"],
                ":explanation": finding.get("explanation"),
                ":open": "open",
                ":fixed": "fixed",
                ":null": None,
            },
            ReturnValues="ALL_OLD",
        )
    except ClientError as err:
        if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        return _refresh_only(table, key, finding)

    old_status = resp.get("Attributes", {}).get("status")
    if old_status is None:
        return "created"
    return "reopened" if old_status == "fixed" else "updated"


def _refresh_only(table, key: dict, finding: dict) -> str:
    """Finding is pending/blocked: refresh evidence, keep its status."""
    resp = table.update_item(
        Key=key,
        UpdateExpression=_REFRESH_ONLY,
        ConditionExpression="attribute_exists(finding_id)",
        ExpressionAttributeValues={
            ":evidence": finding["evidence"],
            ":resource_name": finding["resource_name"],
            ":title": finding.get("title") or finding_title(finding["type"]),
            ":now": finding["updated_at"],
        },
        ReturnValues="ALL_OLD",
    )
    return f"kept_{resp.get('Attributes', {}).get('status', 'unknown')}"


def open_scan_finding_ids(table, finding_types) -> set:
    """finding_id of every open scan finding of these types (Query on status-index, no Scan)."""
    from boto3.dynamodb.conditions import Key

    wanted = set(finding_types)
    ids = set()
    kwargs = {"IndexName": "status-index", "KeyConditionExpression": Key("status").eq("open")}
    while True:
        resp = table.query(**kwargs)
        for item in resp.get("Items", []):
            if item.get("source") == "scan" and item.get("type") in wanted:
                ids.add(item["finding_id"])
        if "LastEvaluatedKey" not in resp:
            return ids
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def resolve_finding(table, finding_id: str, now: str) -> bool:
    """The problem is gone (fixed outside Guardian): open -> fixed. Never touches pending/blocked."""
    try:
        table.update_item(
            Key={"finding_id": finding_id},
            UpdateExpression="SET #status = :fixed, fixed_at = :now, updated_at = :now, resolved_by = :scan",
            ConditionExpression="#status = :open",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={":fixed": "fixed", ":open": "open", ":now": now, ":scan": "scan"},
        )
    except ClientError as err:
        if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        return False
    return True
