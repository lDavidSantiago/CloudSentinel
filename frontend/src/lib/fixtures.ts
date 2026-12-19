import type { AgentEvent, ToolInfo } from "@/lib/stream"

export const FAKE_TOOLS: ToolInfo[] = [
  { name: "list_findings", description: "List findings, filtered by status or severity." },
  { name: "get_finding", description: "Get one finding with its evidence and explanation." },
  { name: "get_stats", description: "Honeypot and AI usage statistics for a day." },
  { name: "run_server_check", description: "Run one read-only check on the server via SSM." },
  { name: "propose_fix", description: "Propose a fix; a human must approve it." },
  { name: "deep_investigate", description: "Hand one hard question to the stronger model." },
]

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
