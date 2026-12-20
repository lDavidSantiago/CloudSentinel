"""Tests for the agent's pure parts: input models, step limit, memory hook, SigV4 auth."""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent"))

from guardian.hooks import GuardianMemoryHookProvider, StepLimitHookProvider  # noqa: E402
from guardian.models import ChatRequest, DeepInvestigateInput  # noqa: E402


def test_chat_request_trims_and_limits():
    assert ChatRequest(message="  hi  ").message == "hi"
    for bad in ("", "   ", None, "x" * 2001):
        with pytest.raises(ValidationError):
            ChatRequest(message=bad)


def test_deep_input_requires_finding_id_format():
    assert DeepInvestigateInput(finding_id="sg_open_ssh#sg-1", question="why?").finding_id == "sg_open_ssh#sg-1"
    with pytest.raises(ValidationError):
        DeepInvestigateInput(finding_id="sg-1", question="why?")


def test_step_limit_cancels_after_max_steps():
    hook = StepLimitHookProvider(max_steps=2)
    hook.on_start(None)
    events = [SimpleNamespace(tool_use={"name": "t"}, cancel_tool=False) for _ in range(3)]
    for e in events:
        hook.on_tool_call(e)
    assert [bool(e.cancel_tool) for e in events] == [False, False, True]
    hook.on_start(None)
    assert hook.steps == 0


class FakeMemory:
    def __init__(self):
        self.saved = []

    def list_events(self, **kw):
        return [
            {"eventTimestamp": 2, "payload": [{"conversational": {"role": "ASSISTANT", "content": {"text": "second"}}}]},
            {"eventTimestamp": 1, "payload": [{"conversational": {"role": "USER", "content": {"text": "first"}}}]},
        ]

    def retrieve_memories(self, **kw):
        return [{"content": {"text": "prod-web-sg is the public web tier"}}]

    def create_event(self, **kw):
        self.saved.append(kw["messages"])


def test_memory_hook_loads_oldest_first_adds_context_and_saves_original_text():
    mem = FakeMemory()
    hook = GuardianMemoryHookProvider(mem, "mem-1", "guardian-team", "s" * 40)
    agent = SimpleNamespace(system_prompt="base", messages=[])

    hook.load_short_term(SimpleNamespace(agent=agent))
    assert agent.system_prompt.index("User: first") < agent.system_prompt.index("Assistant: second")

    user_msg = {"role": "user", "content": [{"text": "is ssh open?"}]}
    hook.add_long_term_context(SimpleNamespace(message=user_msg))
    assert user_msg["content"][0]["text"].startswith(hook.CONTEXT_HEADER)
    assert user_msg["content"][0]["text"].endswith("is ssh open?")

    agent.messages = [user_msg, {"role": "assistant", "content": [{"text": "Yes, on sg-1."}]}]
    hook.save_turn(SimpleNamespace(agent=agent))
    assert mem.saved == [[("is ssh open?", "USER"), ("Yes, on sg-1.", "ASSISTANT")]]


def test_sigv4_auth_signs_request(monkeypatch):
    import boto3
    import httpx2

    from guardian.gateway import AwsSigV4Auth

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "token")
    auth = AwsSigV4Auth(region="us-east-1", session=boto3.Session(region_name="us-east-1"))
    request = httpx2.Request(
        "POST", "https://gw.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
        content=b'{"jsonrpc":"2.0"}', headers={"content-type": "application/json"},
    )
    signed = next(auth.auth_flow(request))
    assert signed.headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    assert "/us-east-1/bedrock-agentcore/aws4_request" in signed.headers["authorization"]
    assert signed.headers["x-amz-security-token"] == "token"


def test_ui_events_maps_text_reasoning_and_tools():
    from guardian.stream import MAX_OUTPUT_CHARS, ui_events

    assert ui_events({"data": "Hi"}) == ["Hi"]
    assert ui_events({"reasoningText": "hmm", "delta": {}, "reasoning": True}) == [{"type": "reasoning", "text": "hmm"}]
    use = {"message": {"role": "assistant", "content": [
        {"text": "Let me check."},
        {"toolUse": {"toolUseId": "t1", "name": "list_findings", "input": {"status": "open"}}},
    ]}}
    assert ui_events(use) == [{"type": "tool_start", "id": "t1", "name": "list_findings", "input": {"status": "open"}}]
    res = {"message": {"role": "user", "content": [
        {"toolResult": {"toolUseId": "t1", "status": "error", "content": [{"text": "x" * (MAX_OUTPUT_CHARS + 5)}]}},
    ]}}
    [end] = ui_events(res)
    assert end["type"] == "tool_end" and end["error"] is True
    assert len(end["output"]) == MAX_OUTPUT_CHARS + 3
    assert ui_events({"result": object()}) == []


def test_log_styles_pick_emoji_by_message():
    import logging

    from guardian.logging_setup import PrettyFormatter

    def fmt(msg, level=logging.INFO):
        return PrettyFormatter(color=False).format(logging.LogRecord("Guardian", level, "", 0, msg, (), None))

    assert "🔧 [chat] -> list_findings" in fmt("[chat] -> list_findings")
    assert "✅ [chat] ok list_findings" in fmt("[chat] ok list_findings")
    assert "🧠 memory: saved turn" in fmt("memory: saved turn")
    assert "❌" in fmt("memory: could not save", logging.ERROR)
    assert "\033[" not in fmt("usage [chat]: input=1")


def test_error_event_sends_code_not_raw_message():
    from guardian.stream import error_event

    class ClientError(Exception):
        response = {"Error": {"Code": "AccessDeniedException", "Message": "arn:aws:iam::123456789012:role/x"}}

    assert error_event("nope") == {"type": "error", "message": "nope"}
    ev = error_event("AWS failed", ClientError("arn:aws:iam::123456789012:role/x is not authorized"))
    assert ev["detail"] == "AccessDeniedException" and "123456789012" not in str(ev)
    assert error_event("x", ValueError("secret"))["detail"] == "ValueError"
