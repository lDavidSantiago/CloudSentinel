# Requirements: dashboard

## Introduction
The dashboard (`frontend/`) shows the account score, the findings and a chat with the investigator agent. It is a React + Vite app with shadcn/ui and AI Elements, built to static files for Amplify Hosting. It works with fake data until the backend URLs are set.

## Requirement 1: score and findings
**User story:** As the account owner, I want to see how safe my account is and what to fix first.

1. THE SYSTEM SHALL show the score (0–100) large, colored by range (≥ 80 green, ≥ 50 amber, else red).
2. THE SYSTEM SHALL list findings sorted by severity (critical → cost) and then `created_at`.
3. Each finding SHALL show severity, source, status, type, resource, the explanation summary and fix steps, and the monthly cost when there is one.
4. WHEN `VITE_FINDINGS_URL` is empty, THE SYSTEM SHALL use the fake findings and show a "Demo findings" badge.

## Requirement 2: chat with the agent
1. WHEN the user sends a message, THE SYSTEM SHALL post `{message, session_id}` to the agent and render the stream as it arrives.
2. THE SYSTEM SHALL show tool calls as collapsible lines ("Running …" → "Ran …" / "Failed to run …") with their input and output.
3. THE SYSTEM SHALL show reasoning as a collapsible "Thinking" → "Thought" line.
4. WHILE the reply has not started or the agent is between steps, THE SYSTEM SHALL show "Guardian is typing..." / "Guardian is thinking..."; WHILE text streams, a blinking cursor.
5. THE SYSTEM SHALL keep one session id (UUID, ≥ 33 characters) per page load, sent in `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`.
6. IF the request fails, THEN THE SYSTEM SHALL show the error in the reply ("Wrong secret key (401)." for 401).

## Requirement 3: tools and slash commands
1. THE SYSTEM SHALL load the tool list from the agent (`{"action":"list_tools"}`) and show it in a collapsible "N tools available" line.
2. WHEN the user types `/` at the start of the message, THE SYSTEM SHALL show a menu of tools filtered by the typed name.
3. THE menu SHALL work with the keyboard: ↑/↓ to move, Enter or Tab to pick, Escape to close.
4. WHEN the message is `/<tool> [details]` for a known tool, THE SYSTEM SHALL show a card with the tool's name and description above the input.
5. WHEN such a message is sent, THE SYSTEM SHALL ask the agent to call that tool (with the details) and explain the result; the user's bubble SHALL show what they typed.

## Requirement 4: security
1. THE SYSTEM SHALL NEVER render attacker or tool data as HTML (React text only, no `dangerouslySetInnerHTML`).
2. THE SYSTEM SHALL read URLs and the secret from `VITE_*` variables, never from the code.

## Requirement 5: layout and theme
1. On wide screens (≥ 1024px), THE findings panel SHALL be resizable (300px to 60%) and collapsible with a header button; when collapsed it SHALL be `inert`.
2. On narrow screens, THE panels SHALL stack and the same button SHALL show or hide the findings.
3. THE SYSTEM SHALL offer a light/dark toggle that follows the system by default and remembers the choice.
