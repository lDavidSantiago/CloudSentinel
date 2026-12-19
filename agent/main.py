"""
Guardian chat agent: Strands on Amazon Bedrock AgentCore Runtime.

Payload:   {"message": "What are my most urgent findings?"}
Response:  streamed text chunks (Server-Sent Events from the runtime).

Models: Haiku answers the chat; the deep_investigate tool hands hard questions to Sonnet.
Tools:  Lambda tools behind the AgentCore Gateway (MCP, IAM auth) + deep_investigate.
Memory: AgentCore Memory, short term (this session) and long term (team facts, preferences).

Local run:  python main.py           (server on :8080, then: python chat.py --dev)
Deploy:     python deploy.py deploy  (SAM stack infra/agent.yaml)
"""

import contextlib

from bedrock_agentcore.memory import MemoryClient
from bedrock_agentcore.runtime import BedrockAgentCoreApp
from pydantic import ValidationError
from strands import Agent
from strands.models import BedrockModel

from guardian.budget import Budget
from guardian.config import ACTOR_ID, CHAT_MODEL_ID, GATEWAY_URL, MAX_STEPS, MAX_TOKENS, MEMORY_ID, REGION
from guardian.deep import READ_ONLY_TOOLS, make_deep_investigate
from guardian.gateway import gateway_tools, make_gateway_client
from guardian.hooks import GuardianMemoryHookProvider, StepLimitHookProvider, ToolLoggingHookProvider
from guardian.logging_setup import logger
from guardian.models import ChatRequest, Usage
from guardian.prompts import CHAT_SYSTEM_PROMPT
from guardian.stream import ui_events

LOCAL_SESSION_ID = "local-dev-session-0000000000000000000001"  # AgentCore requires >= 33 chars

app = BedrockAgentCoreApp()
chat_model = BedrockModel(model_id=CHAT_MODEL_ID, region_name=REGION, max_tokens=MAX_TOKENS)
memory_client = MemoryClient(region_name=REGION) if MEMORY_ID else None
budget = Budget()


@app.entrypoint
async def invoke(payload: dict, context=None):
    try:
        request = ChatRequest(message=(payload or {}).get("message"))
    except ValidationError as exc:
        yield f"Invalid request: {exc.errors()[0]['msg']}"
        return

    session_id = getattr(context, "session_id", None) or LOCAL_SESSION_ID
    logger.info("=" * 70)
    logger.info("message (session ...%s): %s", session_id[-8:], request.message[:120])

    if not budget.try_consume():
        yield "Guardian reached today's AI limit. Try again tomorrow or check the dashboard."
        return

    hooks = [StepLimitHookProvider(MAX_STEPS), ToolLoggingHookProvider(label="chat")]
    if memory_client:
        hooks.insert(0, GuardianMemoryHookProvider(memory_client, MEMORY_ID, ACTOR_ID, session_id))
    else:
        logger.warning("MEMORY_ID not set: running without memory")

    gateway = make_gateway_client(GATEWAY_URL) if GATEWAY_URL else None
    if gateway is None:
        logger.warning("GATEWAY_URL not set: running without Lambda tools")

    result = None
    try:
        with gateway if gateway else contextlib.nullcontext():
            tools = gateway_tools(gateway) if gateway else []
            read_only = [t for t in tools if t.tool_name in READ_ONLY_TOOLS]
            agent = Agent(
                model=chat_model,
                system_prompt=CHAT_SYSTEM_PROMPT,
                tools=[*tools, make_deep_investigate(read_only, budget)],
                hooks=hooks,
                callback_handler=None,  # no raw model stream in the console
            )
            async for event in agent.stream_async(request.message):
                if "result" in event:
                    result = event["result"]
                for ui_event in ui_events(event):
                    yield ui_event
    except Exception:
        logger.exception("invocation failed")
        yield "\n\nSorry, something failed on Guardian's side. Check the agent logs."
    finally:
        if result is not None:
            budget.record(Usage.from_result(result), "chat")


if __name__ == "__main__":
    app.run()
