# Guardian

AI agent that protects your AWS account: detects insecure configurations and forgotten spending, shows real attacks with a honeypot, investigates with Bedrock and applies fixes only with human approval. Built with Kiro.

> **AI investigates, the human decides.** The agent can read almost everything and can change nothing.

## Architecture

```
Scanner Lambda (boto3, read-only) ──┐
                                    ├→ Findings (DynamoDB) → Investigator agent (Bedrock + tools) → Dashboard → Approve → Fix Lambda
Honeypot EC2 (Cowrie) → CloudWatch → Collector Lambda (rules) ──┘
```

- **Scanner:** open SSH/RDP, public S3, root without MFA, old access keys, idle EC2, unused EBS, unassociated Elastic IPs.
- **Honeypot:** Cowrie in Docker records what real attackers do on ports 22 and 23.
- **Collector:** groups events by IP, scores them with rules and only sends the suspicious ones to the AI (e.g. 10,000 events → 3 calls).
- **Agent:** Bedrock (Claude Sonnet 4.6) with read-only tools, including a fixed menu of server checks via SSM.
- **Fix:** the only Lambda with write permissions; it only acts after human approval, and every fix is reversible.

## Security by design
- One least-privilege IAM role per Lambda; the AI has no write permissions.
- The agent has no shell: it can only pick checks from the SSM document `Guardian-ReadOnlyChecks`.
- Attacker data is treated as untrusted (prompt injection protection).
- Cost limits: max steps, tokens and daily calls; cached explanations.

## How we used Kiro

### Specs (spec-driven development)
Each feature was built with a spec in `.kiro/specs/<feature>/` (requirements.md in EARS notation → design.md → tasks.md), reviewing each phase before moving on and running the tasks from `tasks.md`:
- `account-scanner`
- `findings`
- `honeypot-collector`
- `investigator-agent`
- `approval-fixer`
- `dashboard`

### Steering
Rules Kiro reads in every conversation, in `.kiro/steering/`:
- `product.md`: what Guardian is, who it is for and its core principle.
- `tech.md`: stack, models, findings contract and cost limits.
- `structure.md`: folder structure and conventions.
- `security.md`: IAM rules, untrusted data and reversible fixes.

### Hooks
In `.kiro/hooks/`:
- **Tests on Lambda save:** runs or generates the pytest tests.
- **IAM policy review:** reviews each policy against `security.md`.
- **Prompt injection guard:** checks that attacker data stays isolated in prompts.

### MCP
In `.kiro/settings/mcp.json` (no keys, only `${VARIABLE}`):
- **AWS Documentation MCP:** to use boto3, SSM, IAM and Bedrock correctly.
- **AWS Pricing MCP:** to calculate the monthly cost of idle resources.

### Powers
<!-- Fill in with the installed powers and how they were used -->
- **AWS Security Agent (power):** threat modeling of Guardian's own design. _Describe the result._

### Skills
In `.kiro/skills/`:
- `add-scanner-check`: add a check to the scanner.
- `add-agent-tool`: add a tool to the agent.
- `add-server-check`: add a check to the SSM server menu.

### Chat modes
- **Spec** for every new feature.
- **Supervised** for everything touching IAM, the `fix` Lambda or infrastructure: we approve every change.
- **Autopilot** for the dashboard and tests.
- **Vibe** only for exploration and quick fixes.

## Team
<!-- names -->

## Roadmap
CVEs with Amazon Inspector prioritized with honeypot evidence · one-click onboarding of other accounts (CloudFormation + External ID) · any VPS · approvals via Slack or email · fixes as pull requests.
