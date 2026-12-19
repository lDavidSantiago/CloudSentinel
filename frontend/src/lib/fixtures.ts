import type { FindingsResponse } from "@/lib/api"
import type { AgentEvent } from "@/lib/stream"

export const FAKE_FINDINGS: FindingsResponse = {
  score: 47,
  stats: { events: 12480, incidents: 37, suspicious: 9, ai_calls: 3 },
  pending_actions: [],
  findings: [
    {
      finding_id: "sg_open_ssh#sg-0abc123",
      source: "scan",
      type: "sg_open_ssh",
      resource: "sg-0abc123",
      severity: "high",
      monthly_cost: null,
      explanation: {
        summary: "SSH (port 22) is open to the whole internet on prod-web-sg.",
        risk: "Anyone can try to guess your server password.",
        fix_steps: "Remove the 0.0.0.0/0 rule for port 22.",
      },
      action: "fix",
      status: "open",
      created_at: "2026-12-19T19:40:00Z",
    },
    {
      finding_id: "honeypot_attacker#203.0.113.45",
      source: "honeypot",
      type: "honeypot_attacker",
      resource: "203.0.113.45",
      severity: "high",
      monthly_cost: null,
      explanation: {
        summary: "This IP logged in to the honeypot and downloaded a script.",
        risk: "It is an active attacker scanning the internet.",
        fix_steps: "Block the IP in the network ACL.",
      },
      action: "block",
      status: "open",
      created_at: "2026-12-19T19:52:00Z",
    },
    {
      finding_id: "root_no_mfa#account",
      source: "scan",
      type: "root_no_mfa",
      resource: "root",
      severity: "critical",
      monthly_cost: null,
      explanation: {
        summary: "The root user has no MFA.",
        risk: "A leaked password gives full control of the account.",
        fix_steps: "Enable MFA for root in the IAM console.",
      },
      action: "manual",
      status: "open",
      created_at: "2026-12-19T19:40:00Z",
    },
    {
      finding_id: "ec2_idle#i-0def456",
      source: "scan",
      type: "ec2_idle",
      resource: "i-0def456",
      severity: "cost",
      monthly_cost: 30.37,
      explanation: {
        summary: "This instance used under 5% CPU in the last 24 hours.",
        risk: "You pay for a server that does nothing.",
        fix_steps: "Stop the instance if nobody uses it.",
      },
      action: "fix",
      status: "open",
      created_at: "2026-12-19T19:40:00Z",
    },
  ],
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

export async function* fakeAgentStream(message: string): AsyncGenerator<AgentEvent> {
  yield { type: "reasoning", text: `The user asked: "${message.slice(0, 80)}". ` }
  await sleep(400)
  yield { type: "reasoning", text: "I should check the open findings first." }
  await sleep(400)
  yield { type: "tool_start", id: "t1", name: "list_findings", input: { status: "open" } }
  await sleep(900)
  yield { type: "tool_end", id: "t1", output: { count: 4, top: ["root_no_mfa", "sg_open_ssh"] } }
  const answer =
    "Fake reply (no agent URL set). Fix these first:\n\n1. Turn on MFA for root.\n2. Close SSH to the internet on prod-web-sg: the honeypot saw 400 SSH attacks today."
  for (const word of answer.split(/(?<= )/)) {
    await sleep(30)
    yield { type: "text", text: word }
  }
}
