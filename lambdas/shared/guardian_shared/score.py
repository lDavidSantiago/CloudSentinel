"""Account score, sort order and stats. Pure logic, no boto3."""

from decimal import Decimal

from guardian_shared.findings import ACTIVE_STATUSES, SEVERITIES, STATUSES

# product.md: start at 100 and subtract per open/pending finding. Minimum 0.
SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "cost": 5}


def is_active(finding: dict) -> bool:
    return finding.get("status") in ACTIVE_STATUSES


def compute_score(findings) -> int:
    """100 minus points per open/pending finding by severity. Unknown severity counts 0."""
    penalty = sum(SEVERITY_POINTS.get(f.get("severity"), 0) for f in findings if is_active(f))
    return max(0, 100 - penalty)


def _severity_rank(finding: dict) -> int:
    severity = finding.get("severity")
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


def sort_findings(findings) -> list:
    """Critical first, unknown severity last; ties by created_at ascending."""
    return sorted(findings, key=lambda f: (_severity_rank(f), str(f.get("created_at") or "")))


def _number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        return 0
    return value


def compute_stats(findings, pending_count, ai_calls_item, honeypot_item, daily_limit, statuses=STATUSES) -> dict:
    """Stats block for the dashboard and the agent. Missing counter rows count as 0.

    `statuses` lists the statuses that were read, so `by_status` never reports a
    misleading 0 for a status that was not queried.
    """
    by_severity = {s: 0 for s in SEVERITIES}
    by_status = {s: 0 for s in statuses}
    monthly_cost_open = 0.0

    for f in findings:
        if f.get("status") in by_status:
            by_status[f["status"]] += 1
        if is_active(f):
            if f.get("severity") in by_severity:
                by_severity[f["severity"]] += 1
            monthly_cost_open += float(_number(f.get("monthly_cost")))

    ai = ai_calls_item or {}
    hp = honeypot_item or {}
    return {
        "by_severity": by_severity,
        "by_status": by_status,
        "monthly_cost_open": round(monthly_cost_open, 2),
        "pending_actions": int(pending_count),
        "ai_calls": {"today": int(_number(ai.get("count"))), "limit": int(daily_limit)},
        "honeypot": {k: int(_number(hp.get(k))) for k in ("events", "incidents", "suspicious", "ai_calls")},
    }
