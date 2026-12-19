import assert from "node:assert/strict"
import { test } from "node:test"
import { applyEvent, parseSse, type Part } from "./stream.ts"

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
