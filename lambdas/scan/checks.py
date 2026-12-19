"""Scanner checks. Each check only reads (describe_*/list_*/get_*) and returns findings.

Pure helpers (no boto3) are kept separate so they can be tested without AWS.
"""

from guardian_shared.findings import make_finding

SSH_PORT = 22
OPEN_CIDRS = ("0.0.0.0/0", "::/0")
HONEYPOT_TAG = ("guardian:role", "honeypot")
MAX_EVIDENCE_RULES = 5


def is_honeypot(tags: list | None) -> bool:
    """True if the resource has the tag guardian:role = honeypot."""
    key, value = HONEYPOT_TAG
    return any(t.get("Key") == key and t.get("Value") == value for t in tags or [])


def _covers_port(permission: dict, port: int) -> bool:
    protocol = str(permission.get("IpProtocol", ""))
    if protocol == "-1":  # all traffic, all ports
        return True
    if protocol not in ("tcp", "6"):
        return False
    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    if from_port is None or to_port is None:
        return False
    return from_port <= port <= to_port


def open_to_internet(permissions: list, port: int) -> list[dict]:
    """Inbound rules that expose `port` to 0.0.0.0/0 or ::/0. Prefix lists are ignored."""
    exposures = []
    for perm in permissions or []:
        if not _covers_port(perm, port):
            continue
        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
        cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
        for cidr in cidrs:
            if cidr in OPEN_CIDRS:
                exposures.append(
                    {
                        "protocol": str(perm.get("IpProtocol")),
                        "from_port": perm.get("FromPort"),
                        "to_port": perm.get("ToPort"),
                        "cidr": cidr,
                    }
                )
    return exposures


def sg_open_ssh_finding(group: dict) -> dict | None:
    """Finding for one security group, or None if SSH is not open or it is the honeypot."""
    if is_honeypot(group.get("Tags")):
        return None
    exposures = open_to_internet(group.get("IpPermissions", []), SSH_PORT)
    if not exposures:
        return None
    return make_finding(
        finding_type="sg_open_ssh",
        resource=group["GroupId"],
        resource_name=group.get("GroupName"),
        severity="high",
        action="fix",
        evidence={
            "port": SSH_PORT,
            "cidr": exposures[0]["cidr"],
            "rules": exposures[:MAX_EVIDENCE_RULES],
        },
    )


def check_sg_open_ssh(clients: dict) -> list[dict]:
    """Security groups with SSH (22) open to the whole internet (IPv4 or IPv6)."""
    findings = []
    paginator = clients["ec2"].get_paginator("describe_security_groups")
    for page in paginator.paginate():
        for group in page.get("SecurityGroups", []):
            finding = sg_open_ssh_finding(group)
            if finding:
                findings.append(finding)
    return findings
