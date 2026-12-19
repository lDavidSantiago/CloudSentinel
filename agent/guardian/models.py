"""Pydantic models: validate what enters the agent and the arguments of local tools."""

import re

from pydantic import BaseModel, Field, field_validator

from guardian.config import MAX_MESSAGE_CHARS

FINDING_ID_RE = re.compile(r"^[a-z0-9_]{1,40}#[A-Za-z0-9.:/_\-]{1,200}$")


class ChatRequest(BaseModel):
    """Payload sent to the runtime: {"message": "..."}."""

    message: str = Field(description="What the user asked")

    @field_validator("message", mode="before")
    @classmethod
    def clean_message(cls, value):
        if not isinstance(value, str):
            raise ValueError("message must be a string")
        value = value.strip()
        if not value:
            raise ValueError("message is empty")
        if len(value) > MAX_MESSAGE_CHARS:
            raise ValueError(f"message is longer than {MAX_MESSAGE_CHARS} characters")
        return value


class DeepInvestigateInput(BaseModel):
    """Arguments of the deep_investigate tool."""

    finding_id: str = Field(description="Finding to investigate, <type>#<resource>")
    question: str = Field(description="What to find out about it")

    @field_validator("finding_id", mode="before")
    @classmethod
    def check_finding_id(cls, value):
        if not isinstance(value, str) or not FINDING_ID_RE.match(value.strip()):
            raise ValueError(
                f"'{value}' is not a finding_id; use the <type>#<resource> value from list_findings"
            )
        return value.strip()

    @field_validator("question", mode="before")
    @classmethod
    def check_question(cls, value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("question is empty")
        return value.strip()[:500]


class Usage(BaseModel):
    """Token usage of one model run, logged and added to Counters."""

    input_tokens: int = 0
    output_tokens: int = 0

    @classmethod
    def from_result(cls, result) -> "Usage":
        try:
            usage = result.metrics.accumulated_usage
            return cls(input_tokens=usage.get("inputTokens", 0), output_tokens=usage.get("outputTokens", 0))
        except AttributeError:
            return cls()
