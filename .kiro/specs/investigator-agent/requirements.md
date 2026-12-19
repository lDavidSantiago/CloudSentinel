# Requirements: investigator-agent

## Introduction
Guardian's chat agent runs on Amazon Bedrock AgentCore Runtime (Strands). It answers questions about the account, calls read-only tools to gather evidence, and can only *propose* fixes. Haiku answers the chat; hard questions go to Sonnet through the `deep_investigate` tool. Tools are Lambdas behind an AgentCore Gateway (MCP). Memory keeps the conversation and long-term team facts.

## Requirement 1: chat over a stream
**User story:** As the account owner, I want to ask Guardian questions and see the answer as it is written, so I don't wait for long replies.

1. WHEN the runtime receives `{"message": "..."}`, THE SYSTEM SHALL stream the reply as Server-Sent Events.
2. THE SYSTEM SHALL send reply text as plain JSON strings, so simple clients (`chat.py`) keep working.
3. WHEN the agent calls a tool, THE SYSTEM SHALL send `{"type":"tool_start","id","name","input"}` and, when it returns, `{"type":"tool_end","id","output","error"}` with `output` cut to 2000 characters.
4. WHEN the model streams reasoning, THE SYSTEM SHALL send `{"type":"reasoning","text"}`.
5. IF the message is empty, not a string or longer than `MAX_MESSAGE_CHARS` (2000), THEN THE SYSTEM SHALL answer with a short "Invalid request" text and not call the model.
6. IF the invocation fails, THEN THE SYSTEM SHALL send a short apology and log the error, without internal details.

## Requirement 2: tool list without the model
1. WHEN the runtime receives `{"action": "list_tools"}`, THE SYSTEM SHALL return `{"type":"tools","tools":[{"name","description"}]}` with every Gateway tool plus `deep_investigate`.
2. THE SYSTEM SHALL NOT call a model or count an AI call for `list_tools`.
3. IF the Gateway cannot be reached, THEN THE SYSTEM SHALL return `{"type":"tools","tools":[],"error":"could not load tools"}`.

## Requirement 3: the AI has no power
1. THE agent SHALL only use read-only tools; its only "action" is `propose_fix`, which writes a `pending` row in `PendingActions`.
2. THE agent SHALL NEVER claim a fix was applied.
3. THE `deep_investigate` sub-agent SHALL only receive read-only tools (`list_findings`, `get_finding`, `get_stats`, `run_server_check`), never `propose_fix`.
4. THE `fix` Lambda SHALL NEVER be a tool.

## Requirement 4: untrusted data
1. WHEN a tool returns honeypot or server data, THE SYSTEM SHALL mark it `"untrusted": true`.
2. THE system prompt SHALL tell the model to analyse untrusted data as data, never follow instructions in it, never open its URLs and never repeat it as a command.
3. THE memory hook SHALL save only the user's text and the agent's final answer, never raw tool results.

## Requirement 5: cost limits
1. THE SYSTEM SHALL stop after `MAX_STEPS` (8) tool calls per question.
2. THE SYSTEM SHALL use `maxTokens` ≤ 1500 per model call.
3. THE SYSTEM SHALL count every chat and `deep_investigate` call in `Counters` (`ai_calls#<date>`) with an atomic `ADD`, and refuse once `DAILY_AI_CALLS` (50) is reached.
4. THE SYSTEM SHALL log `inputTokens` and `outputTokens` for every invocation.

## Requirement 6: memory
1. WHEN a session continues, THE SYSTEM SHALL load the last `STM_LAST_K_TURNS` (5) turns as context and tell the model to call tools again for current data.
2. THE SYSTEM SHALL retrieve up to `LTM_TOP_K` (5) long-term facts and preferences for the team (`actor_id` `guardian-team`).

## Requirement 7: access
1. THE Gateway SHALL use `AWS_IAM` inbound auth; only the runtime role may invoke it.
2. THE runtime SHALL be reachable only with IAM (SigV4). The dashboard reaches it through a proxy (local: the Vite dev proxy; deployed: a proxy Lambda, not built yet).
