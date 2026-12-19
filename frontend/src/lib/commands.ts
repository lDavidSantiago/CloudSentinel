// Slash commands: "/get_stats today" -> ask the agent to call get_stats. Pure, so `node --test` can run it.
import type { ToolInfo } from "./stream.ts"

// While the user is still typing the name ("/get_st"): the tools to suggest.
export function suggestTools(text: string, tools: ToolInfo[]): ToolInfo[] {
  const m = /^\/(\w*)$/.exec(text)
  if (!m) return []
  const q = m[1].toLowerCase()
  return tools.filter((t) => t.name.toLowerCase().includes(q))
}

// A complete command ("/get_stats" or "/get_stats for today") naming a known tool.
export function parseCommand(text: string, tools: ToolInfo[]): { tool: ToolInfo; rest: string } | null {
  const m = /^\/(\w+)(?:\s+([\s\S]*))?$/.exec(text.trim())
  const tool = m && tools.find((t) => t.name === m[1])
  return tool ? { tool, rest: (m[2] ?? "").trim() } : null
}

// What the agent receives. The agent still picks the arguments and keeps all its limits.
export function commandPrompt(tool: ToolInfo, rest: string): string {
  const details = rest ? ` Details from the user: ${rest}` : ""
  return `Call the ${tool.name} tool now.${details} Then explain the result in plain words.`
}
