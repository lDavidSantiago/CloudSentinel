import assert from "node:assert/strict"
import { test } from "node:test"
import { commandPrompt, parseCommand, suggestTools } from "./commands.ts"

const tools = [
  { name: "get_stats", description: "Daily numbers" },
  { name: "get_finding", description: "One finding" },
  { name: "list_findings", description: "All findings" },
]

test("suggestTools filters while typing the name only", () => {
  assert.deepEqual(suggestTools("/", tools).length, 3)
  assert.deepEqual(suggestTools("/get", tools).map((t) => t.name), ["get_stats", "get_finding"])
  assert.deepEqual(suggestTools("/FIND", tools).map((t) => t.name), ["get_finding", "list_findings"])
  assert.deepEqual(suggestTools("/get_stats ", tools), [])
  assert.deepEqual(suggestTools("hello /get", tools), [])
})

test("parseCommand needs a known tool and keeps the details", () => {
  assert.equal(parseCommand("/get_stats", tools)?.tool.name, "get_stats")
  assert.deepEqual(parseCommand("  /get_finding  sg_open_ssh#sg-1 ", tools)?.rest, "sg_open_ssh#sg-1")
  assert.equal(parseCommand("/unknown", tools), null)
  assert.equal(parseCommand("what is /get_stats", tools), null)
})

test("commandPrompt names the tool", () => {
  assert.equal(
    commandPrompt(tools[0], "for today"),
    "Call the get_stats tool now. Details from the user: for today Then explain the result in plain words."
  )
})
