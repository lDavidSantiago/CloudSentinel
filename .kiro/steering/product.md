---
inclusion: always
---

# Product: Guardian

Guardian is an AI agent that protects the AWS accounts of students and small teams that don't have a security team.

## What it does
1. **Scans the real account**: insecure configurations (SSH/RDP open to the internet, public S3 buckets, root without MFA, old access keys) and forgotten spending (idle EC2 instances, unused EBS volumes, unassociated Elastic IPs).
2. **Shows real attacks**: a honeypot (Cowrie) records what attackers on the internet do.
3. **Investigates with AI**: an agent (Bedrock) uses read-only tools to gather context and prioritize what to fix first.
4. **Fixes with human approval**: the AI only proposes; a human approves every fix, and every automatic fix is reversible.

## Target user
Students, startups and small teams in Latin America with an AWS account and no security expert. All user-facing text is in **plain English**, without jargon.

## Core principle
**AI investigates, the human decides.** The AI can read almost everything and can change nothing.

## Score
The account has a score from 0 to 100. It starts at 100 and subtracts for each open finding by severity: critical 25, high 15, medium 8, low 3, cost 5. Minimum 0. When a finding is fixed, the score goes up.

## Out of scope (roadmap, slides only)
Inspector/CVEs, onboarding of other accounts (CloudFormation + External ID), VPS outside AWS, Slack approvals, fixes as pull requests.
