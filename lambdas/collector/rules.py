"""Honeypot rules: parse Cowrie lines, group them into incidents and score them. Pure logic, no boto3.

Everything inside a Cowrie event (commands, usernames, passwords, URLs) was written by
attackers. Here it is only matched as text; it is never executed, and it is trimmed
before it is stored.
"""

import json
import re
from datetime import datetime, timezone

WINDOW_MS = 10 * 60 * 1000  # an incident = one src_ip inside one 10-minute window

# Weights from .kiro/skills/read-honeypot-logs/SKILL.md. Each rule counts once per incident.
RULES = {
    "login_success": 3,
    "recon": 2,
    "download": 5,
    "persistence": 5,
    "miner_or_bot": 4,
    "tunnel": 5,
}
SUSPICIOUS_SCORE = 5
CRITICAL_SCORE = 10

MAX_ITEMS = 20  # commands / usernames kept in evidence
MAX_CHARS = 200  # characters per command / username

RECON_COMMANDS = {"uname", "whoami", "nproc", "free", "w", "id"}
DOWNLOAD_COMMANDS = {"wget", "curl"}
PERSISTENCE_MARKERS = ("crontab", "authorized_keys", "chmod +x", "/etc/rc.local", "systemctl enable")
MINER_MARKERS = ("xmrig", "minerd", "stratum+tcp", "mirai", "kinsing")

_SPLIT_COMMANDS = re.compile(r"&&|\|\||[;|&\n]")


def truncate(text, limit: int = MAX_CHARS) -> str:
    text = str(text)
    return text if len(text) <= limit else text[:limit]


def iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def window_start(ms: int) -> int:
    return ms - ms % WINDOW_MS


def parse_event(cw_event: dict) -> dict | None:
    """One CloudWatch event -> Cowrie fields + "ts" (ms). None if it is not usable."""
    try:
        data = json.loads(cw_event.get("message", ""))
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    src_ip = data.get("src_ip")
    if not isinstance(src_ip, str) or not src_ip or len(src_ip) > 45:
        return None
    data["ts"] = int(cw_event["timestamp"])
    return data


def group_incidents(events: list[dict]) -> dict[tuple[str, int], list[dict]]:
    """Parsed events -> {(src_ip, window_start_ms): [events in time order]}."""
    incidents: dict[tuple[str, int], list[dict]] = {}
    for ev in sorted(events, key=lambda e: e["ts"]):
        incidents.setdefault((ev["src_ip"], window_start(ev["ts"])), []).append(ev)
    return incidents


def _commands(events: list[dict]) -> list[str]:
    return [
        str(e["input"])
        for e in events
        if e.get("eventid") == "cowrie.command.input" and isinstance(e.get("input"), (str, int, float))
    ]


def _command_words(command: str) -> list[list[str]]:
    """'cd /tmp; wget x && sh y' -> [['cd', '/tmp'], ['wget', 'x'], ['sh', 'y']]."""
    parts = []
    for part in _SPLIT_COMMANDS.split(command.lower()):
        words = part.split()
        if words:
            parts.append([w.rsplit("/", 1)[-1] if i == 0 else w for i, w in enumerate(words)])
    return parts


def rule_hits(events: list[dict]) -> list[str]:
    """Names of the rules an incident hits, sorted."""
    eventids = {e.get("eventid") for e in events}
    hits = set()
    if "cowrie.login.success" in eventids:
        hits.add("login_success")
    if "cowrie.session.file_download" in eventids:
        hits.add("download")
    if "cowrie.direct-tcpip.request" in eventids:
        hits.add("tunnel")

    for command in _commands(events):
        lowered = command.lower()
        for words in _command_words(command):
            if words[0] in RECON_COMMANDS:
                hits.add("recon")
            if any(w in DOWNLOAD_COMMANDS for w in words):
                hits.add("download")
        if "cat /proc/cpuinfo" in lowered:
            hits.add("recon")
        if any(m in lowered for m in PERSISTENCE_MARKERS):
            hits.add("persistence")
        if any(m in lowered for m in MINER_MARKERS):
            hits.add("miner_or_bot")
    return sorted(hits)


def score(hits: list[str]) -> int:
    return sum(RULES.get(h, 0) for h in set(hits))


def severity(points: int) -> str:
    if points >= CRITICAL_SCORE:
        return "critical"
    if points >= SUSPICIOUS_SCORE:
        return "high"
    return "low"


def trimmed_commands(events: list[dict]) -> list[str]:
    return [truncate(c) for c in _commands(events)[:MAX_ITEMS]]


def build_evidence(events: list[dict], hits: list[str], points: int, fingerprint: str, window_ms: int) -> dict:
    """Evidence of one incident. Attacker text is capped; passwords are never kept."""
    usernames = []
    for e in events:
        if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success") and e.get("username") is not None:
            name = truncate(e["username"])
            if name not in usernames:
                usernames.append(name)
    return {
        "first_seen": iso(events[0]["ts"]),
        "last_seen": iso(events[-1]["ts"]),
        "window": iso(window_ms),
        "event_count": len(events),
        "failed_logins": sum(e.get("eventid") == "cowrie.login.failed" for e in events),
        "successful_logins": sum(e.get("eventid") == "cowrie.login.success" for e in events),
        "usernames_tried": usernames[:MAX_ITEMS],
        "commands": trimmed_commands(events),
        "rule_hits": hits,
        "score": points,
        "fingerprint": fingerprint,
    }
