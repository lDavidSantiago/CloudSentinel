"""All configuration comes from environment variables (set by infra/agent.yaml on the runtime).

For local runs, export the same variables; `python deploy.py env` prints them from the stack.
"""

import os


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


REGION = os.environ.get("AWS_REGION", "us-east-1")

# Models: Haiku answers the chat, Sonnet is called only through the deep_investigate tool.
CHAT_MODEL_ID = os.environ.get("CHAT_MODEL_ID", "us.anthropic.claude-haiku-4-5-20251001-v1:0")
DEEP_MODEL_ID = os.environ.get("DEEP_MODEL_ID", "us.anthropic.claude-sonnet-4-6")

# AgentCore resources
MEMORY_ID = os.environ.get("MEMORY_ID", "")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "")

# DynamoDB (budget counter)
TABLE_COUNTERS = os.environ.get("TABLE_COUNTERS", "")

# Cost limits (steering/tech.md)
MAX_STEPS = _int("MAX_STEPS", 8)
MAX_TOKENS = min(_int("MAX_TOKENS", 1500), 1500)
DAILY_AI_CALLS = _int("DAILY_AI_CALLS", 50)
MAX_MESSAGE_CHARS = _int("MAX_MESSAGE_CHARS", 2000)

# Memory: one shared identity for the team (no per-user auth in the MVP)
ACTOR_ID = os.environ.get("ACTOR_ID", "guardian-team")
STM_LAST_K_TURNS = _int("STM_LAST_K_TURNS", 5)
LTM_TOP_K = _int("LTM_TOP_K", 5)
# Must match the namespaces in infra/agent.yaml (GuardianMemory strategies)
LTM_NAMESPACES = {
    "SEMANTIC": "guardian/{actorId}/facts",
    "USER_PREFERENCE": "guardian/{actorId}/preferences",
}

LOG_LEVEL = os.environ.get("GUARDIAN_LOG_LEVEL", "INFO").upper()
