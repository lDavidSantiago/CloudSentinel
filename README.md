# Guardian — AI security & cost guard for AWS

Students and small teams run AWS accounts without a security expert. **Guardian is that expert**: an AI agent that finds insecure configurations and forgotten spending, watches a honeypot for real attackers, explains everything in plain English, and tells you what to fix first.

> **AI investigates, the human decides.** The agent can read almost everything and change nothing. Its only write-like action, `propose_fix`, saves a pending action; AWS only changes when a human presses **Approve** or **Close SSH**, and every fix can be undone.

![Guardian dashboard: security score, findings and the agent's fix-first plan](docs/screenshots/guardian-01-overview.png)

![Guardian architecture](docs/guardian-architecture.png)

<sub>Blue = chat request · solid = calls and reads/writes · dashed = log stream and scheduled poll. Source: [`docs/guardian-architecture.html`](docs/guardian-architecture.html) · dark version: [`docs/guardian-architecture-dark.png`](docs/guardian-architecture-dark.png).</sub>

## See it working

All screenshots are from the running dashboard against our real AWS account. Resource IDs, the account number and IP addresses are blurred.

**1. "What should I fix first?"** The agent calls `list_findings` and ranks the work: root without MFA and the honeypot compromise first, manual fixes next, then the money. The left panel shows the security score, today's stats and every finding grouped by type (screenshot at the top).

**2. Catch a real attacker.** The honeypot collector turns raw Cowrie logs into incidents. Here an attacker logged in, ran recon, downloaded a script, set it to persist and started a crypto miner. Attacker data is marked **untrusted**, so it can't steer the AI.

![Guardian explaining who is attacking the honeypot](docs/screenshots/guardian-02-honeypot.png)

**3. Find forgotten spending.** An unused Elastic IP and an unattached EBS volume: $3.73/month wasted, priced with real AWS prices.

![Guardian finding unused resources and their monthly cost](docs/screenshots/guardian-03-cost.png)

**4. Check the server for CVEs.** `/check_cves` reads the installed packages over SSM (read-only) and matches them against OSV.dev: 436 packages scanned, 17 fixable CVEs with the fixed version and the exploit chance (EPSS) of each, plus the exact command to patch them.

![Guardian listing fixable CVEs on the EC2 server](docs/screenshots/guardian-04-check-cves.png)

**5. Guardrails, not just prompts.** Asked to close SSH on the honeypot, `propose_fix` refuses: the honeypot is tagged and is never modified. Rules that mix SSH with other ports get manual steps instead of an automatic change.

![Guardian refusing to fix the honeypot security group](docs/screenshots/guardian-05-guardrail.png)

**6. Close open ports from the chat.** Ask "Close SSH on demo-ssh-ipv4": the agent checks the live security group, calls `propose_fix` and shows exactly which rule it will remove. Nothing changes in AWS until you press **Approve**; every other rule is left alone and the change can be undone from the findings panel.

![Guardian proposing to close SSH and waiting for approval](docs/screenshots/guardian-chat-approve.png)

**7. Slash commands.** Type `/` to run any agent tool directly.

![Slash command menu with the agent tools](docs/screenshots/guardian-06-slash-commands.png)

**8. Human-approved, reversible fixes.** Fixes approved by a human move to the **Fixed** tab, each with an **Undo fix** button.

![Fixed tab with undoable fixes](docs/screenshots/guardian-07-fixed.png)

**9. The audited server.** The **Instance** tab shows the EC2 server Guardian watches: state, type, zone, IPs, security groups and whether the SSM agent is online.

![Instance tab with the audited EC2 server](docs/screenshots/guardian-08-instance.png)

<details>
<summary>Light mode</summary>

![Guardian in light mode](docs/screenshots/guardian-09-light.png)

</details>

## Agent tools

The chat agent has 8 tools, all read-only except `propose_fix`, which only saves a proposal:

| Tool | What it does |
|---|---|
| `list_findings` | Findings, most severe first, with the security score (0–100) and today's stats: severity and status, open monthly cost, pending actions, AI calls and honeypot numbers. |
| `run_scan` | Rescans the AWS account and saves the results as findings. It only refreshes findings and never changes AWS. |
| `check_cves` | Reads the EC2 server's package list over SSM and matches it against OSV.dev (Ubuntu security data): CVE, severity, installed and fixed versions, EPSS. |
| `get_finding` | One finding with its full evidence and explanation. Honeypot evidence is marked untrusted. |
| `get_instance` | The audited EC2 instance: name, state, type, zone, launch time, IPs, security groups and SSM status. |
| `propose_fix` | Checks the live security group and returns the exact steps to close SSH open to the internet. Nothing changes until a human presses **Approve**. |
| `run_server_check` | Runs one check from a fixed, read-only SSM menu: `os_version`, `security_updates`, `upgradable_packages`, `key_software_versions`, `listening_ports`, `ssh_config`, `shell_users`, `installed_packages`. |
| `deep_investigate` | Hands a hard question about one finding to a stronger model (Claude Sonnet) with read-only tools only. |

## What it does today

| Part | Where | What it does |
|---|---|---|
| **Chat agent** | `agent/` | Strands agent on **Amazon Bedrock AgentCore Runtime**. Claude Haiku answers fast and streams its tool calls and reasoning; `deep_investigate` escalates to Claude Sonnet. |
| **Tool gateway** | `infra/agent.yaml` | **AgentCore Gateway** (MCP, AWS IAM auth, not open to the internet) in front of the tools Lambda. |
| **Agent tools** | `lambdas/agent_tools/` | The 8 tools above. |
| **Scanner** | `lambdas/scan/` | Scans the account and writes findings: SSH open (`sg_open_ssh`), RDP open (`sg_open_rdp`), public S3 buckets (`s3_public`), root without MFA (`root_no_mfa`), old access keys (`old_access_key`), idle EC2 (`ec2_idle`), unattached EBS (`ebs_unattached`), unused Elastic IPs (`eip_unused`). Cost findings include the monthly price. |
| **Honeypot collector** | `lambdas/collector/` | Every 2 minutes reads the Cowrie honeypot logs from CloudWatch, groups them into incidents per attacker IP, scores them (login, recon, download, persistence, miner/bot, tunnel) and writes `honeypot_attacker` findings with a plain-English explanation. |
| **Fixer** | `lambdas/fix/` | The only Lambda with write permissions. Closes SSH open to the internet after a human approves (from the findings panel or an agent proposal in the chat), locks the finding while it works, and can **undo** every fix. It never touches the honeypot or rules that also open other ports. |
| **Server checks** | `ssm/Guardian-ReadOnlyChecks.yaml` | The AI has **no shell**: it can only pick a check from a fixed, read-only SSM menu. |
| **Memory** | `infra/agent.yaml` | **AgentCore Memory**: short term (the session) and long term (team facts and preferences). |
| **Findings API** | `lambdas/findings/` | Lists findings and computes the account score (0–100). |
| **Data** | `infra/template.yaml` | DynamoDB: `Findings`, `ExplanationCache`, `PendingActions`, `Counters`. |
| **Dashboard** | `frontend/` | React + Vite + Tailwind + shadcn/ui: security score and stats, findings grouped by type with severity filters, **Findings / Fixed / Instance** tabs, Close SSH and Undo buttons, streaming chat with visible tool and reasoning traces, Approve cards for agent proposals, slash commands, suggested questions, light/dark. |

## Security by design
- One least-privilege IAM role per Lambda, and tests check each policy file against the template.
- The AI has no write permissions in AWS and no shell access. Only the fix Lambda can change AWS, and only the dashboard can call it.
- Fixes are reversible (exact TCP 22 rules are revoked and `undo` recreates them), and the honeypot (`guardian:role = honeypot`) is never modified.
- Attacker data is treated as untrusted (prompt-injection protection): it is matched as text, trimmed, and never executed.
- **Cost limits** on every model call: max 8 steps, `maxTokens` ≤ 1500, a daily budget of AI calls in `Counters` (shown in the dashboard), and token usage logged on every call.

## Run it

```bash
# Tests
pip install -r requirements-dev.txt
pytest

# Agent: local, or deploy the SAM stack
cd agent && python main.py          # then: python chat.py --dev
cd agent && python deploy.py deploy

# Dashboard
cd frontend && npm install && npm run dev
```

## Team
- David Santiago Velasco Triana
- Jhojan Stiven Castaño Jejen
- Phanor Alejandro Castillo Cadavid

## Roadmap
More automatic fixes (RDP, public S3) with the same approve + undo flow · blocking honeypot attackers · Scan button in the dashboard · Amplify deploy · onboarding of other accounts (CloudFormation + External ID) · approvals via Slack or email.
