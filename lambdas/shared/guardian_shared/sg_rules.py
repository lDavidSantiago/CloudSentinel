"""Security group rule helpers shared by scan and fix. Pure logic, no boto3."""

SSH_PORT = 22
OPEN_CIDRS = ("0.0.0.0/0", "::/0")
HONEYPOT_TAG = ("guardian:role", "honeypot")
_TCP = ("tcp", "6")


def is_honeypot(tags: list | None) -> bool:
    """True if the resource has the tag guardian:role = honeypot."""
    key, value = HONEYPOT_TAG
    return any(t.get("Key") == key and t.get("Value") == value for t in tags or [])


def covers_port(protocol, from_port, to_port, port: int) -> bool:
    """True if a rule with this protocol and port range lets `port` through over TCP."""
    protocol = str(protocol or "")
    if protocol == "-1":  # all traffic, all ports
        return True
    if protocol not in _TCP or from_port is None or to_port is None:
        return False
    return from_port <= port <= to_port


def is_exact_port(protocol, from_port, to_port, port: int) -> bool:
    """True if the rule opens only `port` over TCP (safe to revoke without side effects)."""
    return str(protocol or "") in _TCP and from_port == port and to_port == port
