"""Pure logic of the fix Lambda for sg_open_ssh (no boto3, testable without AWS)."""

import re

from guardian_shared.sg_rules import OPEN_CIDRS, SSH_PORT, covers_port, is_exact_port

FINDING_ID_RE = re.compile(r"^sg_open_ssh#sg-[0-9a-f]{8,17}$")
SG_ID_RE = re.compile(r"^sg-[0-9a-f]{8,17}$")
ACTION_ID_RE = re.compile(r"^act-[0-9a-f]{8}$")  # made by propose_fix in lambdas/agent_tools
OPERATIONS = ("apply", "undo")
ALLOWED_KEYS = {"finding_id", "operation"}
MAX_STEP = 300
MAX_NAME = 100
APPROVED_BY = "dashboard"


def validate_request(body) -> tuple[str | None, str, str | None]:
    """(finding_id, operation, action_id) from the request body, or ValueError with a short reason.
    {"action_id"} alone approves an agent proposal: the finding comes from PendingActions."""
    if not isinstance(body, dict):
        raise ValueError("body must be a JSON object")
    if "action_id" in body:
        if set(body) != {"action_id"}:
            raise ValueError("action_id must be the only field")
        if not isinstance(body["action_id"], str) or not ACTION_ID_RE.match(body["action_id"]):
            raise ValueError("action_id must look like act-<8 hex>")
        return None, "apply", body["action_id"]
    unknown = sorted(str(k) for k in body if k not in ALLOWED_KEYS)
    if unknown:
        raise ValueError(f"unknown field: {unknown[0][:50]}")
    finding_id = body.get("finding_id")
    if not isinstance(finding_id, str) or not FINDING_ID_RE.match(finding_id):
        raise ValueError("finding_id must look like sg_open_ssh#sg-<id>")
    operation = body.get("operation", "apply")
    if operation not in OPERATIONS:
        raise ValueError("operation must be apply or undo")
    return finding_id, operation, None


def ssh_exposing_rules(rules: list) -> list[dict]:
    """Inbound rules (DescribeSecurityGroupRules items) that let anyone reach port 22."""
    exposing = []
    for rule in rules or []:
        if rule.get("IsEgress"):
            continue
        cidr = rule.get("CidrIpv4") or rule.get("CidrIpv6")
        if cidr not in OPEN_CIDRS:
            continue
        protocol = str(rule.get("IpProtocol", ""))
        if not covers_port(protocol, rule.get("FromPort"), rule.get("ToPort"), SSH_PORT):
            continue
        exposing.append({
            "rule_id": rule.get("SecurityGroupRuleId"),
            "protocol": protocol,
            "from_port": rule.get("FromPort"),
            "to_port": rule.get("ToPort"),
            "cidr": cidr,
            "description": rule.get("Description") or None,
        })
    return exposing


def split_exact(exposing: list[dict]) -> tuple[list[dict], list[dict]]:
    """(rules that open only TCP 22, rules that also open other ports)."""
    exact, broad = [], []
    for rule in exposing:
        target = exact if is_exact_port(rule["protocol"], rule["from_port"], rule["to_port"], SSH_PORT) else broad
        target.append(rule)
    return exact, broad


def _describe(rule: dict) -> str:
    if rule["protocol"] == "-1":
        what = "all traffic"
    else:
        what = f"TCP ports {rule['from_port']}-{rule['to_port']}"
    return f"rule {rule['rule_id']} allows {what} from {rule['cidr']}"


def manual_steps(sg_id: str, group_name: str | None, broad: list[dict]) -> list[str]:
    """Plain-English steps to close SSH by hand without closing the other ports."""
    name = (group_name or sg_id)[:MAX_NAME]
    rules = "; ".join(_describe(r) for r in broad)
    steps = [
        f"Open the EC2 console, go to Security Groups and select {name} ({sg_id}).",
        f"In Inbound rules, {rules}. That includes SSH (port 22), so Guardian did not change it automatically.",
        "Edit each of those rules: change the source to your own IP (My IP), or split the rule "
        "so port 22 is not open to everyone while the other ports keep working.",
        "Save the rules and run a new scan in Guardian to confirm SSH is closed.",
    ]
    return [s[:MAX_STEP] for s in steps]


def saved_rule(rule: dict) -> dict:
    """The part of a revoked rule stored in remediation (enough to recreate it)."""
    return {k: rule[k] for k in ("rule_id", "protocol", "from_port", "to_port", "cidr", "description")}


def to_ip_permissions(rule: dict) -> list[dict]:
    """IpPermissions to recreate one saved rule. Only exact TCP 22 from an open CIDR is accepted,
    so a tampered remediation row can never open anything else."""
    try:
        from_port, to_port = int(rule["from_port"]), int(rule["to_port"])
    except (KeyError, TypeError, ValueError) as err:
        raise ValueError("saved rule has invalid ports") from err
    protocol, cidr = str(rule.get("protocol", "")), rule.get("cidr")
    if not is_exact_port(protocol, from_port, to_port, SSH_PORT) or cidr not in OPEN_CIDRS:
        raise ValueError("saved rule is not an SSH rule")
    ip_range = {"CidrIp": cidr} if cidr == "0.0.0.0/0" else {"CidrIpv6": cidr}
    if rule.get("description"):
        ip_range["Description"] = str(rule["description"])[:255]
    ranges_key = "IpRanges" if cidr == "0.0.0.0/0" else "Ipv6Ranges"
    return [{"IpProtocol": "tcp", "FromPort": from_port, "ToPort": to_port, ranges_key: [ip_range]}]


def audit_entry(operation: str, sg_id: str, rules: list[dict], now: str) -> dict:
    return {
        "operation": operation,
        "by": APPROVED_BY,
        "at": now,
        "security_group": sg_id,
        "rules": [r.get("rule_id") for r in rules],
    }
