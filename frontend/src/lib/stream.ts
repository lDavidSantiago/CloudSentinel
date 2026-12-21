// Pure helpers for the agent stream (no imports, so `node --test` can run them).

export type Part =
  | { type: "text"; text: string }
  | { type: "reasoning"; text: string; done: boolean }
  | {
      type: "tool"
      id: string
      name: string
      input?: unknown
      output?: unknown
      status: "running" | "done" | "error"
    }
  | { type: "error"; message: string; detail?: string }

// What the agent may send. Today it only sends plain strings (= text);
// the other types light up the reasoning and tool traces once the agent emits them.
export type AgentEvent =
  | { type: "text"; text: string }
  | { type: "reasoning"; text: string }
  | { type: "tool_start"; id: string; name: string; input?: unknown }
  | { type: "tool_end"; id: string; output?: unknown; error?: boolean }
  | { type: "tools"; tools: ToolInfo[]; error?: string }
  | { type: "tool_result"; name: string; result: Record<string, unknown> }
  | { type: "error"; message: string; detail?: string }

export type ToolInfo = { name: string; description: string }

const closeReasoning = (parts: Part[]) =>
  parts.map((p) => (p.type === "reasoning" ? { ...p, done: true } : p))

export function applyEvent(parts: Part[], ev: AgentEvent): Part[] {
  const last = parts.at(-1)
  switch (ev.type) {
    case "text": {
      const closed = closeReasoning(parts)
      return last?.type === "text"
        ? [...closed.slice(0, -1), { ...last, text: last.text + ev.text }]
        : [...closed, { type: "text", text: ev.text }]
    }
    case "reasoning":
      return last?.type === "reasoning"
        ? [...parts.slice(0, -1), { ...last, text: last.text + ev.text }]
        : [...parts, { type: "reasoning", text: ev.text, done: false }]
    case "tool_start":
      return [
        ...closeReasoning(parts),
        { type: "tool", id: ev.id, name: ev.name, input: ev.input, status: "running" },
      ]
    case "tool_end":
      return parts.map((p) =>
        p.type === "tool" && p.id === ev.id
          ? { ...p, output: ev.output, status: ev.error ? "error" : "done" }
          : p
      )
    case "error":
      // Nothing still running will finish now: fail open tools, close the thought.
      return [
        ...closeReasoning(parts).map((p) =>
          p.type === "tool" && p.status === "running" ? { ...p, status: "error" as const } : p
        ),
        { type: "error", message: ev.message, detail: ev.detail },
      ]
    default: // tools, tool_result, and event types from a newer agent
      return parts
  }
}

// propose_fix found a change Guardian can make: the chat shows it and waits for Approve.
export type OpenPort = { port: string; protocol: string; source: string; risk: string; closes: boolean }
export type Proposal = { action_id: string; finding_id: string; group: string; open_ports: OpenPort[]; steps: string[] }

export function proposalOf(part: Part): Proposal | null {
  if (part.type !== "tool" || part.status !== "done" || !part.name.endsWith("propose_fix")) return null
  let v: unknown = part.output
  // The Gateway result can arrive as JSON text, sometimes wrapped as {"result": ...}.
  for (let i = 0; i < 3; i++) {
    if (typeof v === "string") {
      try {
        v = JSON.parse(v)
      } catch {
        return null
      }
    } else if (v && typeof v === "object" && "result" in v) v = (v as { result: unknown }).result
    else break
  }
  const p = v as Partial<Proposal> | null
  if (!p || typeof p.action_id !== "string" || typeof p.finding_id !== "string") return null
  if (!Array.isArray(p.steps) || p.steps.length === 0) return null
  const ports = Array.isArray(p.open_ports) ? p.open_ports : []
  return {
    action_id: p.action_id,
    finding_id: p.finding_id,
    group: typeof p.group === "string" ? p.group : (p.finding_id.split("#")[1] ?? p.finding_id),
    open_ports: ports.map((o) => ({
      port: String(o?.port ?? "?"),
      protocol: String(o?.protocol ?? ""),
      source: String(o?.source ?? ""),
      risk: String(o?.risk ?? ""),
      closes: o?.closes === true,
    })),
    steps: p.steps.map(String),
  }
}

// The stream ended with a tool still running: the connection dropped mid-reply.
export function endStream(parts: Part[]): Part[] {
  return parts.some((p) => p.type === "tool" && p.status === "running")
    ? applyEvent(parts, { type: "error", message: "The reply stopped before the tool finished.", detail: "stream closed" })
    : parts
}

// Splits Server-Sent Events. Returns the complete events and the unfinished tail to keep buffering.
export function parseSse(buffer: string): { events: AgentEvent[]; rest: string } {
  const blocks = buffer.replace(/\r\n/g, "\n").split("\n\n")
  const rest = blocks.pop() ?? ""
  const events: AgentEvent[] = []
  for (const block of blocks) {
    const data = block
      .split("\n")
      .filter((l) => l.startsWith("data:"))
      .map((l) => l.slice(5).replace(/^ /, ""))
      .join("\n")
    if (!data) continue
    let value: unknown
    try {
      value = JSON.parse(data)
    } catch {
      value = data
    }
    if (typeof value === "string") events.push({ type: "text", text: value })
    else if (value && typeof value === "object" && "type" in value) events.push(value as AgentEvent)
  }
  return { events, rest }
}
