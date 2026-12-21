import assert from "node:assert/strict"
import { test } from "node:test"
import { applyEvent, endStream, parseSse, proposalOf, type Part } from "./stream.ts"

test("parseSse handles JSON strings, objects, raw text and partial blocks", () => {
  const { events, rest } = parseSse(
    'data: "Hel"\n\ndata: {"type":"tool_start","id":"t1","name":"list_findings"}\n\ndata: lo\n\ndata: "par'
  )
  assert.deepEqual(events, [
    { type: "text", text: "Hel" },
    { type: "tool_start", id: "t1", name: "list_findings" },
    { type: "text", text: "lo" },
  ])
  assert.equal(rest, 'data: "par')
})

test("applyEvent merges text, closes reasoning and finishes tools", () => {
  let parts: Part[] = []
  parts = applyEvent(parts, { type: "reasoning", text: "think" })
  parts = applyEvent(parts, { type: "tool_start", id: "t1", name: "x" })
  parts = applyEvent(parts, { type: "tool_end", id: "t1", output: { ok: 1 } })
  parts = applyEvent(parts, { type: "text", text: "a" })
  parts = applyEvent(parts, { type: "text", text: "b" })
  assert.deepEqual(parts, [
    { type: "reasoning", text: "think", done: true },
    { type: "tool", id: "t1", name: "x", input: undefined, output: { ok: 1 }, status: "done" },
    { type: "text", text: "ab" },
  ])
})

test("error event fails running tools, closes reasoning and adds an error part", () => {
  let parts = applyEvent([], { type: "reasoning", text: "hmm" })
  parts = applyEvent(parts, { type: "tool_start", id: "t1", name: "scan" })
  parts = applyEvent(parts, { type: "error", message: "boom", detail: "ThrottlingException" })
  assert.deepEqual(parts.map((p) => (p.type === "tool" ? p.status : p.type === "reasoning" ? p.done : p.type)), [true, "error", "error"])
  assert.deepEqual(parts.at(-1), { type: "error", message: "boom", detail: "ThrottlingException" })
})

test("endStream flags a tool left running, leaves finished replies alone", () => {
  const done = applyEvent([], { type: "text", text: "hi" })
  assert.equal(endStream(done), done)
  const cut = endStream(applyEvent([], { type: "tool_start", id: "t1", name: "scan" }))
  assert.equal(cut.at(-1)?.type, "error")
})

test("unknown event types are ignored", () => {
  assert.deepEqual(applyEvent([], { type: "future" } as never), [])
})

test("proposalOf reads a finished propose_fix result, wrapped or not, and ignores the rest", () => {
  const result = {
    action_id: "act-0123abcd",
    finding_id: "sg_open_ssh#sg-0abc",
    group: "web (sg-0abc)",
    open_ports: [{ port: "22", protocol: "TCP", source: "0.0.0.0/0", risk: "SSH", closes: true }],
    steps: ["Remove rule"],
  }
  const tool = (output: unknown, name = "guardian-tools___propose_fix", status = "done" as const): Part => ({
    type: "tool", id: "t1", name, output, status,
  })
  assert.deepEqual(proposalOf(tool(JSON.stringify({ result }))), result)
  assert.deepEqual(proposalOf(tool(result)), result)
  assert.equal(proposalOf(tool(JSON.stringify({ result: { error: "manual" } }))), null)
  // An older agent without open_ports/group still gets a card.
  const old = proposalOf(tool({ action_id: "act-1", finding_id: "sg_open_ssh#sg-9", steps: ["x"] }))
  assert.deepEqual([old?.group, old?.open_ports], ["sg-9", []])
  assert.equal(proposalOf(tool("{'action_id': 'act-1'}")), null) // not JSON
  assert.equal(proposalOf(tool(result, "get_finding")), null)
  assert.equal(proposalOf({ type: "text", text: "x" }), null)
})
