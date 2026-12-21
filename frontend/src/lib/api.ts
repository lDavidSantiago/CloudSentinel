import { CONFIG } from "@/config"
import { FAKE_TOOLS, fakeAgentStream } from "@/lib/fixtures"
import { toPanelData, type PanelData } from "@/lib/findings"
import { parseSse, type AgentEvent, type ToolInfo } from "@/lib/stream"

const headers = () => ({ [CONFIG.secretHeader]: CONFIG.secret })

async function failMessage(res: Response) {
  return res.status === 401 ? "Wrong secret key (401)." : `Request failed (${res.status}).`
}

// Run one read-only tool through the agent without the model: {"action": "tool", "name", "args"}.
async function callTool(name: string, args: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  if (!CONFIG.agentUrl) throw new Error("No agent configured (VITE_AGENT_URL).")
  const res = await fetch(CONFIG.agentUrl, {
    method: "POST",
    headers: { ...headers(), "Content-Type": "application/json" },
    body: JSON.stringify({ action: "tool", name, args }),
  })
  if (!res.ok) throw new Error(await failMessage(res))
  const event = parseSse((await res.text()) + "\n\n").events.find((e) => e.type === "tool_result")
  if (!event || event.type !== "tool_result") throw new Error(`The agent sent no ${name} result. Restart the agent.`)
  if (typeof event.result.error === "string") throw new Error(event.result.error)
  return event.result
}

// Findings come from DynamoDB: through the findings Lambda URL when it is set, otherwise
// through the agent's list_findings tool. There is no fake data.
export async function getFindings(): Promise<PanelData> {
  if (CONFIG.findingsUrl) {
    const res = await fetch(CONFIG.findingsUrl, { headers: headers() })
    if (!res.ok) throw new Error(await failMessage(res))
    return toPanelData(await res.json())
  }
  return toPanelData(await callTool("list_findings", { limit: 10 }))
}

// The fix Lambda: a human clicked Fix or Undo. Only the finding ID goes out; the Lambda
// reads the security group from DynamoDB. 409 "manual" is an answer, not an error.
export type RevokedRule = { rule_id: string; protocol: string; from_port: number; to_port: number; cidr: string }
export type FixResult = {
  result: "fixed" | "reopened" | "manual"
  finding_id: string
  manual_steps?: string[]
  revoked_rules?: RevokedRule[]
  security_group?: string
}

export function runFix(findingId: string, operation: "apply" | "undo"): Promise<FixResult> {
  return postFix({ finding_id: findingId, operation }, findingId)
}

// The user pressed Approve on an agent proposal in the chat: the Lambda applies the saved plan.
export function approveAction(actionId: string): Promise<FixResult> {
  return postFix({ action_id: actionId }, "")
}

async function postFix(request: Record<string, string>, findingId: string): Promise<FixResult> {
  if (!CONFIG.fixUrl) throw new Error("No fix URL configured (VITE_FIX_URL).")
  const res = await fetch(CONFIG.fixUrl, {
    method: "POST",
    headers: { ...headers(), "Content-Type": "application/json" },
    body: JSON.stringify(request),
  })
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>
  if (body.result === "manual") {
    const steps = Array.isArray(body.manual_steps) ? body.manual_steps.map(String) : []
    return { result: "manual", finding_id: String(body.finding_id ?? findingId), manual_steps: steps }
  }
  if (!res.ok) throw new Error(typeof body.error === "string" ? body.error : await failMessage(res))
  return body as FixResult
}

// The audited EC2 instance (get_instance tool).
export type Instance = {
  instance_id: string
  name: string | null
  state: string | null
  instance_type: string | null
  availability_zone: string | null
  launch_time: string | null
  platform: string | null
  architecture: string | null
  public_ip: string | null
  private_ip: string | null
  security_groups: { id: string; name: string }[]
  honeypot: boolean
  ssm: { ping_status?: string; last_ping?: string; platform?: string; agent_version?: string; error?: string } | null
}

export async function getInstance(): Promise<Instance> {
  return (await callTool("get_instance")) as Instance
}

// Same endpoint as the chat: {"action": "list_tools"} answers without calling the model.
export async function getTools(): Promise<ToolInfo[]> {
  if (!CONFIG.agentUrl) return FAKE_TOOLS
  const res = await fetch(CONFIG.agentUrl, {
    method: "POST",
    headers: { ...headers(), "Content-Type": "application/json" },
    body: JSON.stringify({ action: "list_tools" }),
  })
  if (!res.ok) throw new Error(await failMessage(res))
  const event = parseSse((await res.text()) + "\n\n").events.find((e) => e.type === "tools")
  if (!event || event.type !== "tools") throw new Error("The agent sent no tool list.")
  if (event.error) throw new Error(event.error)
  return event.tools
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
