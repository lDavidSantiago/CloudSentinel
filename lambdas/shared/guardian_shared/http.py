"""Helpers for the two kinds of caller every Lambda has. Pure logic, no boto3.

- Function URL (dashboard): HTTP event with requestContext, needs x-guardian-secret.
- Direct invoke (agent, lambda:InvokeFunction): plain JSON event, authorized by IAM.

CORS is NOT set here. It is configured on each Function URL in infra/template.yaml.
If the function also returned CORS headers, Lambda would send both on GET/POST and
the browser rejects a duplicated Access-Control-Allow-Origin.
"""

import hmac
import json
from decimal import Decimal

SECRET_HEADER = "x-guardian-secret"


def is_function_url(event) -> bool:
    """Function URL events always carry requestContext; direct invokes do not."""
    return isinstance(event, dict) and "requestContext" in event


def http_method(event: dict) -> str:
    return ((event.get("requestContext") or {}).get("http") or {}).get("method", "")


def authorized(event: dict, expected: str) -> bool:
    """Constant-time check of x-guardian-secret. Fails closed if the secret is not set."""
    headers = event.get("headers") or {}
    if not isinstance(headers, dict):
        return False
    provided = next((v for k, v in headers.items() if str(k).lower() == SECRET_HEADER), "")
    if not expected or not isinstance(provided, str) or not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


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


def http_response(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(to_json_safe(body), default=str),
    }


def log(level: str, msg: str, **fields) -> None:
    """One JSON line per log entry. Never pass secrets or raw attacker data."""
    print(json.dumps({"level": level, "msg": msg, **fields}, default=str))
