"""Fingerprint of an attack and fixed explanations. Pure logic, no boto3.

Two attackers running the same script from different IPs, with different download
URLs or random file names, get the same fingerprint, so the AI explains it only once.
"""

import hashlib
import re

_URL = re.compile(r"\b(?:https?|ftp|tftp)://\S+", re.IGNORECASE)
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
# Tokens of 6+ characters that mix letters and digits: random names, hashes, IDs.
_RANDOM = re.compile(r"(?<![\w.-])(?=[\w.-]*[a-z])(?=[\w.-]*\d)[\w.-]{6,}(?![\w.-])")
_DIGITS = re.compile(r"\d+")
_SPACES = re.compile(r"\s+")


def normalize(command: str) -> str:
    text = str(command).lower()
    text = _URL.sub("<url>", text)
    text = _IPV4.sub("<ip>", text)
    text = _RANDOM.sub("<rand>", text)
    text = _DIGITS.sub("<n>", text)
    return _SPACES.sub(" ", text).strip()


def fingerprint(commands: list[str], hits: list[str]) -> str:
    """sha256 of the unique normalized commands plus the rule hits, 32 hex characters."""
    normalized = sorted({n for n in (normalize(c) for c in commands) if n})
    payload = "\n".join(normalized) + "\n|" + ",".join(sorted(set(hits)))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def cache_key(fp: str) -> str:
    return f"fp#{fp}"


_RULE_TEXT = {
    "login_success": "logged in with a guessed password",
    "recon": "looked at what kind of machine it was",
    "download": "tried to download a file",
    "persistence": "tried to stay on the machine after a restart",
    "miner_or_bot": "used tools linked to crypto miners or botnets",
    "tunnel": "tried to send its own traffic through the server",
}

_FIX_STEPS = (
    "Approve the block in the dashboard to deny this IP in the network ACL. "
    "On your real servers, allow SSH only from your own IP and use SSH keys instead of passwords."
)


def fixed_explanation(hits: list[str], points: int) -> dict:
    """Plain-English explanation built from the rule names only (never from attacker text)."""
    actions = [_RULE_TEXT[h] for h in sorted(set(hits)) if h in _RULE_TEXT]
    did = "; ".join(actions) if actions else "tried to log in"
    if points >= 5:
        risk = (
            "On a real server this would mean an attacker inside your machine. "
            "Block the IP and check that no server of yours accepts passwords on SSH."
        )
    else:
        risk = (
            "This is early activity: no damage yet, but the same IP may come back with a real attack. "
            "On a real server, a guessed password would give the attacker a shell."
        )
    return {
        "summary": f"An attacker on the honeypot {did} (score {points}).",
        "risk": risk,
        "fix_steps": _FIX_STEPS,
    }
