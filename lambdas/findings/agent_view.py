"""What the investigator agent sees from findings: argument checks and trimming.

Pure logic, no boto3. Lives with the findings Lambda because no other Lambda uses it.
"""

from guardian_shared.findings import FINDING_TYPES, SEVERITIES, SOURCES, STATUSES, finding_title
from guardian_shared.http import to_json_safe

MAX_LIMIT = 10
MAX_TEXT = 300
MAX_LIST_ITEMS = 10
HONEYPOT_MAX_COMMANDS = 5
HONEYPOT_COMMAND_MAX_CHARS = 200

_ENUM_ARGS = {"status": STATUSES, "severity": SEVERITIES, "type": FINDING_TYPES, "source": SOURCES}
_FIELDS = (
    "finding_id", "type", "resource", "resource_name", "severity",
    "status", "action", "monthly_cost", "created_at",
)
_HONEYPOT_EVIDENCE = ("event_count", "score", "rule_hits", "commands")


def validate_args(event):
    """Optional filters from the agent. Returns (args, None) or (None, error)."""
    if event is None:
        event = {}
    if not isinstance(event, dict):
        return None, "arguments must be a JSON object"

    unknown = sorted(str(k)[:50] for k in set(event) - set(_ENUM_ARGS) - {"limit"})
    if unknown:
        return None, "unknown argument: " + ", ".join(unknown)

    args = {"limit": MAX_LIMIT}
    for name, allowed in _ENUM_ARGS.items():
        if name in event:
            value = event[name]
            if not isinstance(value, str) or value not in allowed:
                return None, f"invalid {name}: must be one of {', '.join(allowed)}"
            args[name] = value

    if "limit" in event:
        limit = event["limit"]
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
            return None, f"invalid limit: must be an integer from 1 to {MAX_LIMIT}"
        args["limit"] = limit
    return args, None


def matches(finding: dict, args: dict) -> bool:
    return all(finding.get(k) == args[k] for k in ("status", "severity", "type", "source") if k in args)


def _truncate(value):
    if isinstance(value, str):
        return value[:MAX_TEXT]
    if isinstance(value, dict):
        return {str(k)[:50]: _truncate(v) for k, v in list(value.items())[:MAX_LIST_ITEMS]}
    if isinstance(value, (list, tuple)):
        return [_truncate(v) for v in list(value)[:MAX_LIST_ITEMS]]
    return value


def trim(finding: dict) -> dict:
    """Small version of a finding. Honeypot data is marked untrusted (written by attackers)."""
    finding = to_json_safe(finding)
    out = {k: _truncate(finding.get(k)) for k in _FIELDS}
    # rows written before titles existed have none
    out["title"] = _truncate(finding.get("title") or finding_title(str(finding.get("type") or "")))

    explanation = finding.get("explanation")
    summary = explanation.get("summary") if isinstance(explanation, dict) else None
    out["summary"] = summary[:MAX_TEXT] if isinstance(summary, str) else None

    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    if finding.get("source") == "honeypot" or finding.get("type") == "honeypot_attacker":
        trimmed = {k: _truncate(evidence[k]) for k in _HONEYPOT_EVIDENCE if k in evidence}
        if isinstance(evidence.get("commands"), list):
            trimmed["commands"] = [
                str(c)[:HONEYPOT_COMMAND_MAX_CHARS] for c in evidence["commands"][:HONEYPOT_MAX_COMMANDS]
            ]
        out["evidence"] = trimmed
        out["untrusted"] = True
    else:
        out["evidence"] = _truncate(evidence)
    return out
