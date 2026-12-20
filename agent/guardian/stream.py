"""Turn Strands stream events into the chat UI events (frontend/src/lib/stream.ts).

Text stays a plain string, so older clients (chat.py) keep working.
Tool calls and reasoning become small dicts the dashboard draws as traces.
"""

import json

MAX_OUTPUT_CHARS = 4000  # a cut result is not JSON anymore, and the chat's approval card reads it


def _result_text(tool_result: dict) -> str:
    parts = []
    for item in tool_result.get("content", []):
        if "text" in item:
            parts.append(item["text"])
        elif "json" in item:
            parts.append(json.dumps(item["json"], default=str))  # JSON, so the dashboard can read it
    text = "\n".join(parts)
    return text[:MAX_OUTPUT_CHARS] + ("..." if len(text) > MAX_OUTPUT_CHARS else "")


def ui_events(event: dict) -> list:
    if "data" in event:
        return [event["data"]]
    if event.get("reasoning") and event.get("reasoningText"):
        return [{"type": "reasoning", "text": event["reasoningText"]}]
    message = event.get("message")
    if not isinstance(message, dict):
        return []
    out = []
    for block in message.get("content", []):
        if "toolUse" in block:
            use = block["toolUse"]
            out.append({"type": "tool_start", "id": use["toolUseId"], "name": use["name"], "input": use.get("input")})
        elif "toolResult" in block:
            res = block["toolResult"]
            out.append(
                {
                    "type": "tool_end",
                    "id": res["toolUseId"],
                    "output": _result_text(res),
                    "error": res.get("status") == "error",
                }
            )
    return out


def error_event(message: str, exc: BaseException | None = None) -> dict:
    """An error the chat draws as a red trace. `detail` is only the AWS error code or exception
    class: raw exception text can carry ARNs and the account ID, so it stays in the logs."""
    event = {"type": "error", "message": message}
    if exc is not None:
        response = getattr(exc, "response", None)  # botocore ClientError
        code = response.get("Error", {}).get("Code") if isinstance(response, dict) else None
        event["detail"] = str(code or type(exc).__name__)[:80]
    return event
