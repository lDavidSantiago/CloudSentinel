"""Write findings to the Findings table with UpdateItem only (no reads, no PutItem)."""

from botocore.exceptions import ClientError

# Statuses a scan may (re)set to "open". A "fixed" finding whose problem is still
# present is reopened. "pending" and "blocked" belong to a human/agent workflow and
# are never changed by a scan.
_REOPENABLE = ("open", "fixed")

_NEW_OR_REOPEN = (
    "SET #type = :type, #source = :source, #resource = :resource,"
    " resource_name = :resource_name, severity = :severity, #action = :action,"
    " evidence = :evidence, updated_at = :now, #status = :open,"
    " created_at = if_not_exists(created_at, :now),"
    " monthly_cost = if_not_exists(monthly_cost, :monthly_cost),"
    " explanation = if_not_exists(explanation, :null),"
    " fixed_at = :null, approved_by = :null"
)

_REFRESH_ONLY = "SET evidence = :evidence, resource_name = :resource_name, updated_at = :now"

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
                ":source": finding["source"],
                ":resource": finding["resource"],
                ":resource_name": finding["resource_name"],
                ":severity": finding["severity"],
                ":action": finding["action"],
                ":evidence": finding["evidence"],
                ":now": finding["updated_at"],
                ":monthly_cost": finding["monthly_cost"],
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
            ":now": finding["updated_at"],
        },
        ReturnValues="ALL_OLD",
    )
    return f"kept_{resp.get('Attributes', {}).get('status', 'unknown')}"
