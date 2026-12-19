# Guardian — AI security & cost guard for AWS

Students and small teams run AWS accounts without a security expert. **Guardian is that expert**: an AI agent that finds insecure configurations and forgotten spending, explains them in plain English, and tells you what to fix first. Built with **Kiro**.

> **AI investigates, the human decides.** The agent can read almost everything and change nothing. Its only write action, `propose_fix`, creates a pending action that a human approves.

![Guardian architecture](docs/guardian-architecture.png)

<sub>Solid = built · faded/dashed = designed, not built yet. Dark version: [`docs/guardian-architecture-dark.png`](docs/guardian-architecture-dark.png).</sub>

## See it working

**1. Scan the account from the chat.** The agent runs `run_scan`, finds SSH open to the internet on the honeypot's security group, and the score drops to 85/100.

![Guardian scanning the account from the chat](docs/screenshots/01-scan.png)

**2. Check the server for CVEs.** `/check_cves` reads the installed packages over SSM (read-only) and matches them against known vulnerabilities: 17 fixable CVEs, each with the version that fixes it.

![Guardian listing fixable CVEs on the EC2 server](docs/screenshots/02-check-cves.png)

## What it does today

| Part | Where | What it does |
|---|---|---|
| **Chat agent** | `agent/` | Strands agent on **Amazon Bedrock AgentCore Runtime**. Claude Haiku answers fast; the `deep_investigate` tool hands hard questions to Claude Sonnet with read-only tools only. |
| **Tool gateway** | `infra/agent.yaml` | **AgentCore Gateway** (MCP, AWS IAM auth, not open to the internet) in front of the tools Lambda. |
| **Agent tools** | `lambdas/agent_tools/` | `run_scan`, `list_findings`, `get_finding`, `get_stats`, `run_server_check`, `check_cves`, `propose_fix`, among others. |
| **Server checks** | `ssm/Guardian-ReadOnlyChecks.yaml` | The AI has **no shell**: it can only pick a check from a fixed, read-only SSM menu. |
| **Memory** | `infra/agent.yaml` | **AgentCore Memory**: short term (the session) and long term (team facts and preferences). |
| **Scanner** | `lambdas/scan/` | Scans the account and writes findings (MVP: SSH open to the internet, `sg_open_ssh`). |
| **Findings API** | `lambdas/findings/` | Lists findings and computes the account score (0–100). |
| **Data** | `infra/template.yaml` | DynamoDB: `Findings`, `ExplanationCache`, `PendingActions`, `Counters`. |
| **Dashboard** | `frontend/` | React + Vite + Tailwind + shadcn/ui: streaming chat with visible tool and reasoning traces, findings panel, slash commands, light/dark. |

## Security by design
- One least-privilege IAM role per Lambda, and tests check each policy file against the template.
- The AI has no write permissions in AWS and no shell access.
- Attacker data is treated as untrusted (prompt-injection protection).
- **Cost limits** on every model call: max 8 steps, `maxTokens` ≤ 1500, a daily budget of AI calls in `Counters`, and token usage logged on every call.

## Run it

```bash
# Tests (96 passing)
pip install -r requirements-dev.txt
pytest

# Agent: local, or deploy the SAM stack
cd agent && python main.py          # then: python chat.py --dev
cd agent && python deploy.py deploy

# Dashboard
cd frontend && npm install && npm run dev
```

## How we used Kiro

### Specs (spec-driven development)
Every feature has a spec in `.kiro/specs/<feature>/`: `requirements.md` (EARS notation) → `design.md` → `tasks.md`. We reviewed each phase before moving on and ran the tasks from `tasks.md`.

| Spec | Status |
|---|---|
| `findings` | ✅ done |
| `account-scanner` | ✅ MVP done (deploy pending) |
| `investigator-agent` | ✅ core done |
| `dashboard` | ✅ core done |
| `honeypot-collector` | 📝 designed |
| `approval-fixer` | 📝 designed |

### Steering
Rules Kiro reads in every conversation, in `.kiro/steering/`:
- `product.md`: what Guardian is, who it is for and its core principle.
- `tech.md`: stack, models, findings contract and cost limits.
- `structure.md`: folder structure and conventions.
- `security.md`: IAM rules, untrusted data and reversible fixes.

### Hooks
In `.kiro/hooks/`:
- **Tests on save:** runs or generates the pytest tests when Lambda or agent code changes.
- **IAM policy review:** reviews IAM policies in `iam/` and `infra/` against `security.md`.
- **Prompt injection guard:** checks that attacker data stays isolated in the agent prompts and tools.

### MCP
In `.kiro/settings/mcp.json` (no keys, only `${VARIABLE}`):
- **AWS Documentation MCP:** to use boto3, SSM, IAM and Bedrock correctly.
- **AWS Pricing MCP:** to calculate the monthly cost of idle resources.

### Powers
- **AWS Security Agent (power):** threat modeling of Guardian's own design.

### Skills
In `.kiro/skills/`:
- `add-scanner-check`: add a check to the scanner.
- `add-agent-tool`: add a tool to the agent.
- `add-server-check`: add a check to the SSM server menu.
- `dynamodb-tables`: reference for the four tables, their keys and rules.
- `read-honeypot-logs`: how to read the Cowrie honeypot logs.

### Chat modes
- **Spec** for every new feature.
- **Supervised** for everything touching IAM, fixes or infrastructure: we approve every change.
- **Autopilot** for the dashboard and tests.
- **Vibe** only for exploration and quick fixes.

## Team
- David Santiago Velasco Triana
- Jhojan Stiven Castaño Jejen
- Phanor Alejandro Castillo Cadavid
<!-- add teammates -->

## Roadmap
Honeypot collector · one-click reversible fixes with human approval · more scanner checks (RDP, public S3, root without MFA, old keys, idle EC2/EBS/EIP) · Amplify deploy · onboarding of other accounts (CloudFormation + External ID) · approvals via Slack or email.
