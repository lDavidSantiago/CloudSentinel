---
inclusion: always
---

# Tech stack

- **Region:** us-east-1 (everything in the same region).
- **Backend:** AWS Lambda in **Python 3.12**, with **boto3**. Each Lambda exposed to the frontend uses a **Function URL** (no API Gateway), with CORS enabled.
- **Dashboard authentication:** header `x-guardian-secret`; the value lives in the environment variable `GUARDIAN_SECRET` (never in the code).
- **Data:** DynamoDB, on-demand mode.
  - `Findings` (PK `finding_id`)
  - `ExplanationCache` (PK `cache_key`: finding type or command fingerprint)
  - `PendingActions` (PK `action_id`)
  - `Counters` (PK `counter_id`, e.g. `ai_calls#2026-12-19`)
- **AI:** Amazon Bedrock with the **Converse API** (tool use for the agent).
  - Investigator agent: variable `AGENT_MODEL_ID` = `us.anthropic.claude-sonnet-4-6`
  - Short explanations: variable `EXPLAIN_MODEL_ID` = `us.anthropic.claude-haiku-4-5-20251001-v1:0`
  - Agent fallback: `us.anthropic.claude-sonnet-4-5-20250929-v1:0`
  - Model IDs **always** come from environment variables.
- **Honeypot:** EC2 with Cowrie in Docker; the JSON logs go to the CloudWatch log group `honeypot-cowrie`.
- **Server access for the agent:** SSM Run Command, **only** with the `Guardian-ReadOnlyChecks` document.
- **Scheduling:** EventBridge Scheduler runs `collector` every 2 minutes.
- **Frontend:** React + Vite + Tailwind + shadcn/ui in `frontend/`. `npm run build` outputs static files in `frontend/dist`. URLs and the secret come from `VITE_*` variables (see `frontend/.env.example`); the secret is sent as `x-guardian-secret`. The types in `frontend/src/lib/api.ts` mirror the Lambda responses, and `frontend/src/lib/findings-contract.json` is checked by both the pytest and the frontend tests. Never render attacker data as HTML (no `dangerouslySetInnerHTML`).
- **Tests:** pytest, with `moto` to mock AWS when needed.

## Finding format (contract between everyone)
```json
{
  "finding_id": "sg_open_ssh#sg-0abc123",
  "source": "scan | honeypot",
  "type": "sg_open_ssh",
  "resource": "sg-0abc123",
  "severity": "critical | high | medium | low | cost",
  "monthly_cost": null,
  "evidence": {},
  "explanation": {"summary": "...", "risk": "...", "fix_steps": "..."},
  "action": "fix | block | manual",
  "status": "open | pending | fixed | blocked",
  "created_at": "ISO-8601",
  "fixed_at": null,
  "approved_by": null
}
```

## Cost limits (mandatory in all code that calls Bedrock)
- `MAX_STEPS = 8` per agent investigation.
- `maxTokens` ≤ 1500 per call.
- At most `DAILY_AI_CALLS` (default 50) per day, counted in `Counters`.
- Log `usage.inputTokens` and `usage.outputTokens` from every response.
- Explanations cached by finding type or fingerprint: never explain the same thing twice.

## Agent tools: every Lambda is a tool
- Each Lambda we build (`scan`, `findings`, `collector`, and the ones that follow) is also a **tool of the investigator agent**. Each new Lambda is added to the agent's tool list once it is finished.
- So every `handler(event, context)` must handle two kinds of caller:
  - **Function URL** (dashboard): HTTP event with `requestContext`; check the `x-guardian-secret` header.
  - **Direct invoke** (agent, `lambda:InvokeFunction`): plain JSON event without `requestContext`, already authorized by IAM; skip the header check.
- For the agent, return a small JSON `dict` (top 5–10 items, text ≤ ~300 characters). Return errors as `{"error": "<message>"}`, never as exceptions.
- The tool wrapper lives in `lambdas/investigate/tools/<lambda>.py`. It invokes the Lambda and has a toolSpec with a concrete English description.
- The `investigate` role gets `lambda:InvokeFunction` **only** on the ARNs of the Lambdas that are tools.
- **Exception:** `fix` is **never** a tool. The agent can only ask for changes through `propose_fix` (see `security.md`).
