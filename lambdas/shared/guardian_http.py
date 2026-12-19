"""Pure HTTP helpers for Lambdas exposed through a Function URL.

CORS headers are NOT added here: they are configured on the Function URL in
infra/template.yaml. Adding them in both places duplicates the headers and the
browser rejects the response.
"""

import hmac
import json

from guardian_findings import to_json_safe

SECRET_HEADER = "x-guardian-secret"


def is_http_event(event):
    """Function URL events always carry requestContext; direct invokes do not."""
    return isinstance(event, dict) and "requestContext" in event


def http_method(event):
    return ((event.get("requestContext") or {}).get("http") or {}).get("method", "")


def check_secret(headers, expected):
    """Constant-time comparison. Fails closed if the expected secret is empty."""
    if not expected or not isinstance(headers, dict):
        return False
    provided = None
    for name, value in headers.items():
        if isinstance(name, str) and name.lower() == SECRET_HEADER:
            provided = value
            break
    if not isinstance(provided, str):
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def json_response(status_code, body):
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(to_json_safe(body)),
    }
