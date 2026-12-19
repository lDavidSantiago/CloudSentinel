import { CONFIG } from "@/config"
import { FAKE_FINDINGS, fakeAgentStream } from "@/lib/fixtures"
import { parseSse, type AgentEvent } from "@/lib/stream"

export type Severity = "critical" | "high" | "medium" | "low" | "cost"

// Finding contract from .kiro/steering/tech.md
export type Finding = {
  finding_id: string
  source: "scan" | "honeypot"
  type: string
  resource: string
  severity: Severity
  monthly_cost: number | null
  explanation?: { summary: string; risk: string; fix_steps: string }
  action: "fix" | "block" | "manual"
  status: "open" | "pending" | "fixed" | "blocked"
  created_at: string
}

export type FindingsResponse = {
  score: number
  findings: Finding[]
  pending_actions: unknown[]
  stats: Record<string, number>
}

const headers = () => ({ [CONFIG.secretHeader]: CONFIG.secret })

async function failMessage(res: Response) {
  return res.status === 401 ? "Wrong secret key (401)." : `Request failed (${res.status}).`
}

export async function getFindings(): Promise<FindingsResponse> {
  if (!CONFIG.findingsUrl) return FAKE_FINDINGS
  const res = await fetch(CONFIG.findingsUrl, { headers: headers() })
  if (!res.ok) throw new Error(await failMessage(res))
  return res.json()
}

export async function streamAgent(
  message: string,
  sessionId: string,
  onEvent: (ev: AgentEvent) => void
) {
  if (!CONFIG.agentUrl) {
    for await (const ev of fakeAgentStream(message)) onEvent(ev)
    return
  }
  const res = await fetch(CONFIG.agentUrl, {
    method: "POST",
    headers: {
      ...headers(),
      "Content-Type": "application/json",
      // The local AgentCore server reads the session from this header (needed for memory).
      "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": sessionId,
    },
    body: JSON.stringify({ message, session_id: sessionId }),
  })
  if (!res.ok || !res.body) throw new Error(await failMessage(res))

  // The runtime streams SSE; a proxy that sends plain text chunks also works.
  const isSse = res.headers.get("content-type")?.includes("text/event-stream")
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader()
  let buffer = ""
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    if (!isSse) {
      onEvent({ type: "text", text: value })
      continue
    }
    const parsed = parseSse(buffer + value)
    buffer = parsed.rest
    parsed.events.forEach(onEvent)
  }
  if (isSse) parseSse(buffer + "\n\n").events.forEach(onEvent)
}
