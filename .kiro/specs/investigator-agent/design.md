# Design: investigator-agent

## Overview
```
Dashboard ──/api/agent (Vite proxy, local)──► AgentCore Runtime (agent/main.py, Strands)
chat.py ────invoke_agent_runtime (SigV4)────►   │  Haiku: chat           Sonnet: deep_investigate
                                                │
                                                ├─MCP + SigV4──► AgentCore Gateway ──► agent_tools Lambda ──► DynamoDB / SSM / OSV
                                                ├──────────────► AgentCore Memory (short + long term)
                                                └──ADD─────────► Counters (daily AI budget)
```

## Stacks
- `infra/template.yaml` (`cloudsentinel-data`): the tables.
- `infra/agent.yaml` (`cloudsentinel-agent`): `AgentToolsFunction`, `GatewayRole`, `Gateway` (MCP, `AWS_IAM`), `GuardianToolsTarget`, `ReadOnlyChecksDocument`, `GuardianMemory` (semantic + user-preference strategies), `RuntimeRole`, `AgentRuntime` (zip on managed `PYTHON_3_12`, no container).
- `agent/deploy.py`: `build` (Linux ARM64 wheels), `deploy`, `values` (writes `INFRA_VALUES.md`), `env`, `dev` (runs the agent on :8080 with the stack's values).

## Code
| File | Role |
|---|---|
| `agent/main.py` | `@app.entrypoint`: `list_tools` action, validation, budget, hooks, stream loop. |
| `agent/guardian/config.py` | Every setting from environment variables. |
| `agent/guardian/gateway.py` | MCP client with SigV4; strips the `<target>___` prefix from tool names. |
| `agent/guardian/deep.py` | `deep_investigate`: Sonnet sub-agent with read-only tools only. |
| `agent/guardian/hooks.py` | Step limit, tool logging, memory (load, retrieve, save). |
| `agent/guardian/budget.py` | Daily AI calls in `Counters`, atomic and conditional. |
| `agent/guardian/stream.py` | `ui_events()`: Strands events → chat UI events. |
| `agent/guardian/prompts.py` | Chat and deep system prompts (untrusted-data rules). |
| `agent/guardian/logging_setup.py` | Emoji + color logs (color only in a terminal). |
| `lambdas/agent_tools/handler.py` | Gateway tools: `list_findings`, `get_finding`, `get_stats`, `run_server_check`, `check_cves`, `propose_fix`. |

## Stream contract (shared with `frontend/src/lib/stream.ts`)
| Event | Shape |
|---|---|
| text | `"plain string"` |
| reasoning | `{"type":"reasoning","text"}` |
| tool call | `{"type":"tool_start","id","name","input"}` |
| tool result | `{"type":"tool_end","id","output","error"}` |
| tool list | `{"type":"tools","tools":[{"name","description"}],"error"?}` |

`tool_start` comes from the assistant message that holds the `toolUse` (complete input), not from the partial `current_tool_use` deltas.

## Decisions
- **Lambdas as tools through the Gateway** ("Agent tools" in `tech.md`): adding a tool means adding a Gateway target, not changing the agent.
- **`list_tools` on `/invocations`**: no extra endpoint or infra; the agent already loads the list from the Gateway.
- **One shared `actor_id`**: no per-user auth in the MVP.

## Open items
- Proxy Lambda so the deployed dashboard can call the runtime (checks the secret header, then calls the runtime with IAM).
- Gateway target for the scanner Lambda (`scan_account`), using the `ScanFunctionArn` export.
- The final answer saved to memory can still quote attacker text; consider filtering it.

## Testing
`tests/test_agent.py` (models, step limit, memory hook, SigV4, `ui_events`, log styles) and `tests/test_agent_tools.py` (tools with `moto`).
