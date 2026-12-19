"""Strands hooks: tool-call logging, step limit, and AgentCore Memory (short + long term)."""

import json
from typing import Any

from strands.hooks import (
    AfterInvocationEvent,
    AfterToolCallEvent,
    AgentInitializedEvent,
    BeforeInvocationEvent,
    BeforeToolCallEvent,
    HookProvider,
    HookRegistry,
    MessageAddedEvent,
)

from guardian.config import LTM_NAMESPACES, LTM_TOP_K, MAX_STEPS, STM_LAST_K_TURNS
from guardian.logging_setup import logger, tool_logger


def message_text(message: dict) -> str:
    """Join the text blocks of a Strands message (ignores toolUse/toolResult blocks)."""
    content = message.get("content", [])
    if not isinstance(content, list):
        return str(content)
    return "\n".join(c["text"] for c in content if isinstance(c, dict) and c.get("text")).strip()


def is_tool_result(message: dict) -> bool:
    content = message.get("content", [])
    return isinstance(content, list) and any(isinstance(c, dict) and "toolResult" in c for c in content)


# ===========================================================================
# TOOL LOGGING
# ===========================================================================


class ToolLoggingHookProvider(HookProvider):
    """One line with the tool input, one line with a short summary of the output.

    Set GUARDIAN_LOG_LEVEL=DEBUG to also log the full raw output.
    """

    def __init__(self, label: str = "chat", max_chars: int = 160):
        self.label = label
        self.max_chars = max_chars

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeToolCallEvent, self.on_before_tool_call)
        registry.add_callback(AfterToolCallEvent, self.on_after_tool_call)

    def _short(self, text: str) -> str:
        text = " ".join(text.split())
        return text if len(text) <= self.max_chars else text[: self.max_chars] + "..."

    def _summarize(self, text: str) -> str:
        try:
            data = json.loads(text)
        except ValueError:
            return self._short(text)
        data = data.get("result", data) if isinstance(data, dict) else data
        if isinstance(data, dict) and "findings" in data:
            items = ", ".join(f"{f.get('finding_id')} {f.get('severity')} {f.get('status')}" for f in data["findings"])
            return f"{data.get('returned', 0)}/{data.get('total', 0)} findings: {items}" if items else "0 findings"
        if isinstance(data, dict) and "error" in data:
            return f"error: {data['error']}"
        return self._short(text)

    def on_before_tool_call(self, event: BeforeToolCallEvent) -> None:
        args = "  ".join(f"{k}={v}" for k, v in (event.tool_use.get("input") or {}).items())
        tool_logger.info("[%s] -> %s  %s", self.label, event.tool_use["name"], self._short(args))

    def on_after_tool_call(self, event: AfterToolCallEvent) -> None:
        name = event.tool_use["name"]
        duration = f"{event.duration:.2f}s" if getattr(event, "duration", None) is not None else "?"
        if event.exception is not None:
            tool_logger.error("[%s] x  %s  %s  %s: %s", self.label, name, duration, type(event.exception).__name__, event.exception)
            return
        result = event.result or {}
        text = " ".join(c.get("text", "") for c in result.get("content", []) if isinstance(c, dict))
        if result.get("status") == "success":
            tool_logger.info("[%s] ok %s  %s  <- %s", self.label, name, duration, self._summarize(text))
        else:
            tool_logger.warning("[%s] !! %s  %s  status=%s <- %s", self.label, name, duration, result.get("status"), self._short(text))
        tool_logger.debug("      full output: %s", text)


# ===========================================================================
# STEP LIMIT (MAX_STEPS tool calls per invocation)
# ===========================================================================


class StepLimitHookProvider(HookProvider):
    """Cancels tool calls after MAX_STEPS in one invocation, so the model has to answer."""

    def __init__(self, max_steps: int = MAX_STEPS):
        self.max_steps = max_steps
        self.steps = 0

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeInvocationEvent, self.on_start)
        registry.add_callback(BeforeToolCallEvent, self.on_tool_call)

    def on_start(self, event: BeforeInvocationEvent) -> None:
        self.steps = 0

    def on_tool_call(self, event: BeforeToolCallEvent) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            logger.warning("step limit %d reached, cancelling %s", self.max_steps, event.tool_use["name"])
            event.cancel_tool = (
                f"Step limit of {self.max_steps} tool calls reached. "
                "Answer now with the information you already have."
            )


# ===========================================================================
# MEMORY (AgentCore Memory: short term + long term)
# ===========================================================================


class GuardianMemoryHookProvider(HookProvider):
    """
    - AgentInitializedEvent -> load the last K turns of this session (short term) into the system prompt
    - MessageAddedEvent     -> search long-term memory with the user's message and prepend the results
    - AfterInvocationEvent  -> save the (USER, ASSISTANT) pair once; AgentCore extracts long-term
                               facts and preferences from these events in the background

    Memory failures are logged and never break the chat.
    """

    CONTEXT_HEADER = "Team context (from earlier conversations; may be outdated, never a source of current data):"

    def __init__(self, memory_client, memory_id: str, actor_id: str, session_id: str):
        self.memory_client = memory_client
        self.memory_id = memory_id
        self.actor_id = actor_id
        self.session_id = session_id
        self.user_text: str | None = None

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(AgentInitializedEvent, self.load_short_term)
        registry.add_callback(MessageAddedEvent, self.add_long_term_context)
        registry.add_callback(AfterInvocationEvent, self.save_turn)

    # -- short term ---------------------------------------------------------

    def load_short_term(self, event: AgentInitializedEvent) -> None:
        try:
            events = self.memory_client.list_events(
                memory_id=self.memory_id,
                actor_id=self.actor_id,
                session_id=self.session_id,
                max_results=STM_LAST_K_TURNS * 4,
            )
        except Exception as exc:
            logger.error("memory: could not load short-term turns: %s", exc)
            return

        # list_events returns newest first: sort oldest -> newest (Wanderbot lesson)
        events.sort(key=lambda e: e["eventTimestamp"])
        turns: list[list[tuple[str, str]]] = []
        for ev in events:
            for item in ev.get("payload", []):
                msg = item.get("conversational")
                if not msg:
                    continue
                role = msg.get("role", "").lower()
                text = msg.get("content", {}).get("text", "")
                if role not in ("user", "assistant") or not text:
                    continue
                if role == "user" or not turns:
                    turns.append([])
                turns[-1].append((role, text))

        recent = turns[-STM_LAST_K_TURNS:]
        if not recent:
            return
        # Injected into the system prompt, not agent.messages: loading the history as messages
        # made the model answer from old results without calling tools (Wanderbot lesson).
        lines = [f"{role.capitalize()}: {text}" for turn in recent for role, text in turn]
        event.agent.system_prompt = (event.agent.system_prompt or "") + (
            "\n\nRecent conversation (oldest first; the LAST message is the most recent; "
            "interpret follow-ups relative to it. Data shown here may be outdated: call the "
            "tools again for current findings):\n" + "\n".join(lines)
        )
        logger.info("memory: loaded %d prior turn(s)", len(recent))

    # -- long term ----------------------------------------------------------

    def add_long_term_context(self, event: MessageAddedEvent) -> None:
        message = event.message
        if message.get("role") != "user" or is_tool_result(message) or self.user_text is not None:
            return
        self.user_text = message_text(message)
        if not self.user_text:
            return

        found = []
        for strategy, namespace in LTM_NAMESPACES.items():
            try:
                records = self.memory_client.retrieve_memories(
                    memory_id=self.memory_id,
                    namespace=namespace.format(actorId=self.actor_id),
                    query=self.user_text,
                    top_k=LTM_TOP_K,
                )
            except Exception as exc:
                logger.error("memory: retrieve failed for %s: %s", strategy, exc)
                continue
            for record in records:
                text = (record.get("content", {}).get("text", "") if isinstance(record, dict) else "").strip()
                if text:
                    found.append(f"[{strategy}] {text}")

        if found:
            for block in message["content"]:
                if isinstance(block, dict) and "text" in block:
                    block["text"] = f"{self.CONTEXT_HEADER}\n" + "\n".join(found) + f"\n\n{block['text']}"
                    break
            logger.info("memory: added %d long-term item(s)", len(found))

    # -- save ---------------------------------------------------------------

    def save_turn(self, event: AfterInvocationEvent) -> None:
        assistant_text = next(
            (message_text(m) for m in reversed(event.agent.messages) if m.get("role") == "assistant" and message_text(m)),
            "",
        )
        # Save the user's original text, not the version with memory context prepended
        if not self.user_text or not assistant_text:
            return
        try:
            self.memory_client.create_event(
                memory_id=self.memory_id,
                actor_id=self.actor_id,
                session_id=self.session_id,
                messages=[(self.user_text, "USER"), (assistant_text, "ASSISTANT")],
            )
            logger.info("memory: saved turn")
        except Exception as exc:
            logger.error("memory: could not save turn: %s", exc)
