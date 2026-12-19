"""Pure logic for findings: score, sort, stats, agent arguments and trimming.

No boto3 here, so everything can be tested without AWS. Deployed in the shared
Lambda Layer and imported as a top-level module (`from guardian_findings import ...`).
"""

from decimal import Decimal

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "cost": 5}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "cost")
ACTIVE_STATUSES = ("open", "pending")
ALL_STATUSES = ("open", "pending", "fixed", "blocked")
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
SOURCES = ("scan", "honeypot")

AGENT_MAX_LIMIT = 10
TEXT_MAX_CHARS = 300
LIST_MAX_ITEMS = 10
HONEYPOT_MAX_COMMANDS = 5
HONEYPOT_COMMAND_MAX_CHARS = 200

_AGENT_ENUM_ARGS = {
    "status": ALL_STATUSES,
    "severity": SEVERITY_ORDER,
    "type": FINDING_TYPES,
    "source": SOURCES,
}
_AGENT_FIELDS = (
    "finding_id",
    "type",
    "resource",
    "resource_name",
    "severity",
    "status",
    "action",
    "monthly_cost",
    "created_at",
)
_HONEYPOT_EVIDENCE_FIELDS = ("event_count", "score", "rule_hits", "commands")


def to_json_safe(obj):
    """Recursively convert DynamoDB values (Decimal, set) into JSON-friendly types."""
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    if isinstance(obj, dict):
        return {k: to_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_json_safe(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted(to_json_safe(v) for v in obj)
    return obj


def _number(value):
    if isinstance(value, bool):
        return 0
    if isinstance(value, (int, float, Decimal)):
        return value
    return 0


def is_active(finding):
    return finding.get("status") in ACTIVE_STATUSES


def compute_score(findings):
    """100 minus points per open/pending finding by severity. Minimum 0."""
    penalty = sum(
        SEVERITY_POINTS.get(f.get("severity"), 0) for f in findings if is_active(f)
    )
    return max(0, 100 - penalty)


def _severity_rank(finding):
    severity = finding.get("severity")
    if severity in SEVERITY_ORDER:
        return SEVERITY_ORDER.index(severity)
    return len(SEVERITY_ORDER)


def sort_findings(findings):
    """Sort by severity (critical first, unknown last), then created_at ascending."""
    return sorted(findings, key=lambda f: (_severity_rank(f), str(f.get("created_at") or "")))


def compute_stats(findings, pending_count, ai_calls_item, honeypot_item, daily_limit, statuses=ALL_STATUSES):
    """Build the stats block. Missing counter rows count as 0.

    `statuses` lists the statuses that were read, so `by_status` never reports a
    misleading 0 for a status that was not queried.
    """
    by_severity = {s: 0 for s in SEVERITY_ORDER}
    by_status = {s: 0 for s in statuses}
    monthly_cost_open = 0.0

    for f in findings:
        status = f.get("status")
        if status in by_status:
            by_status[status] += 1
        if is_active(f):
            severity = f.get("severity")
            if severity in by_severity:
                by_severity[severity] += 1
            monthly_cost_open += float(_number(f.get("monthly_cost")))

    ai = ai_calls_item or {}
    hp = honeypot_item or {}
    return {
        "by_severity": by_severity,
        "by_status": by_status,
        "monthly_cost_open": round(monthly_cost_open, 2),
        "pending_actions": int(pending_count),
        "ai_calls": {"today": int(_number(ai.get("count"))), "limit": int(daily_limit)},
        "honeypot": {
            key: int(_number(hp.get(key)))
            for key in ("events", "incidents", "suspicious", "ai_calls")
        },
    }


def validate_agent_args(event):
    """Validate the agent's optional filters. Returns (args, None) or (None, error)."""
    if event is None:
        event = {}
    if not isinstance(event, dict):
        return None, "arguments must be a JSON object"

    unknown = sorted(set(event) - set(_AGENT_ENUM_ARGS) - {"limit"})
    if unknown:
        return None, "unknown argument: " + ", ".join(str(k)[:50] for k in unknown)

    args = {"limit": AGENT_MAX_LIMIT}
    for name, allowed in _AGENT_ENUM_ARGS.items():
        if name not in event:
            continue
        value = event[name]
        if not isinstance(value, str) or value not in allowed:
            return None, f"invalid {name}: must be one of {', '.join(allowed)}"
        args[name] = value

    if "limit" in event:
        limit = event["limit"]
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= AGENT_MAX_LIMIT:
            return None, f"invalid limit: must be an integer from 1 to {AGENT_MAX_LIMIT}"
        args["limit"] = limit

    return args, None


def matches_filters(finding, args):
    return all(
        finding.get(name) == args[name]
        for name in ("status", "severity", "type", "source")
        if name in args
    )


def _truncate(value, max_chars=TEXT_MAX_CHARS):
    if isinstance(value, str):
        return value[:max_chars]
    if isinstance(value, dict):
        return {str(k)[:50]: _truncate(v, max_chars) for k, v in list(value.items())[:LIST_MAX_ITEMS]}
    if isinstance(value, (list, tuple)):
        return [_truncate(v, max_chars) for v in list(value)[:LIST_MAX_ITEMS]]
    return value


def trim_for_agent(finding):
    """Small version of a finding for the agent. Honeypot data is marked untrusted."""
    finding = to_json_safe(finding)
    out = {name: _truncate(finding.get(name)) for name in _AGENT_FIELDS}

    explanation = finding.get("explanation")
    summary = explanation.get("summary") if isinstance(explanation, dict) else None
    out["summary"] = _truncate(summary) if isinstance(summary, str) else None

    evidence = finding.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}

    if finding.get("source") == "honeypot" or finding.get("type") == "honeypot_attacker":
        trimmed = {k: _truncate(evidence[k]) for k in _HONEYPOT_EVIDENCE_FIELDS if k in evidence}
        commands = evidence.get("commands")
        if isinstance(commands, list):
            trimmed["commands"] = [
                str(c)[:HONEYPOT_COMMAND_MAX_CHARS] for c in commands[:HONEYPOT_MAX_COMMANDS]
            ]
        out["evidence"] = trimmed
        out["untrusted"] = True
    else:
        out["evidence"] = _truncate(evidence)

    return out
