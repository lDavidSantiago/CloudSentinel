"""Finding format (contract in .kiro/steering/tech.md). Pure logic, no boto3."""

from datetime import datetime, timezone

from guardian_shared.explanations import default_explanation

FINDING_TYPES = (
    "sg_open_ssh",
    "sg_open_rdp",
    "s3_public",
    "root_no_mfa",
    "old_access_key",
    "ec2_idle",
    "ebs_unattached",
    "eip_unused",
    "honeypot_attacker",
)

# Plain-language title per type, shown in the dashboard; `type` stays the machine key.
FINDING_TITLES = {
    "sg_open_ssh": "SSH Open to the Internet",
    "sg_open_rdp": "Remote Desktop Open to the Internet",
    "s3_public": "Public S3 Bucket",
    "root_no_mfa": "Root User Vulnerability",
    "old_access_key": "Old Access Key",
    "ec2_idle": "Idle Server",
    "ebs_unattached": "Unused Disk",
    "eip_unused": "Unused Public IP",
    "honeypot_attacker": "Honeypot Attacker",
}


def finding_title(finding_type: str) -> str:
    return FINDING_TITLES.get(finding_type) or finding_type.replace("_", " ").title()


# Ordered from most to least urgent: also the sort order of the dashboard.
SEVERITIES = ("critical", "high", "medium", "low", "cost")
ACTIONS = ("fix", "block", "manual")
SOURCES = ("scan", "honeypot")
STATUSES = ("open", "pending", "fixed", "blocked")
# Statuses that still need attention (they count against the score).
ACTIVE_STATUSES = ("open", "pending")


def utc_now() -> str:
    """Current time as ISO 8601 UTC with a trailing Z, e.g. 2026-12-19T19:40:00Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def finding_id(finding_type: str, resource: str) -> str:
    """Idempotent key: re-running a scan updates the same row."""
    return f"{finding_type}#{resource}"


def make_finding(
    *,
    finding_type: str,
    resource: str,
    severity: str,
    action: str,
    evidence: dict,
    source: str = "scan",
    resource_name: str | None = None,
    monthly_cost=None,
) -> dict:
    """Build a new open finding. Use Decimal (not float) for monthly_cost."""
    if finding_type not in FINDING_TYPES:
        raise ValueError(f"unknown finding type: {finding_type}")
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity: {severity}")
    if action not in ACTIONS:
        raise ValueError(f"unknown action: {action}")
    if source not in SOURCES:
        raise ValueError(f"unknown source: {source}")
    if isinstance(monthly_cost, float):
        raise TypeError("monthly_cost must be Decimal, not float")

    now = utc_now()
    return {
        "finding_id": finding_id(finding_type, resource),
        "source": source,
        "type": finding_type,
        "title": finding_title(finding_type),
        "resource": resource,
        "resource_name": resource_name,
        "severity": severity,
        "monthly_cost": monthly_cost,
        "evidence": evidence,
        "explanation": default_explanation(finding_type),
        "action": action,
        "status": "open",
        "created_at": now,
        "updated_at": now,
        "fixed_at": None,
        "approved_by": None,
    }
