import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"
import { FAKE_FINDINGS } from "./fixtures.ts"
import { displayName, honeypotFunnel, money, pendingWithFinding, severityCounts, summaryLines } from "./findings-view.ts"

const contract = JSON.parse(readFileSync(new URL("./findings-contract.json", import.meta.url), "utf8"))
const keys = (o: object) => Object.keys(o).sort()

test("fake data has the same shape as the real findings response", () => {
  assert.deepEqual(keys(FAKE_FINDINGS), contract.response)
  assert.deepEqual(keys(FAKE_FINDINGS.stats), contract.stats)
  assert.deepEqual(keys(FAKE_FINDINGS.stats.ai_calls), contract["stats.ai_calls"])
  assert.deepEqual(keys(FAKE_FINDINGS.stats.by_severity), contract["stats.by_severity"])
  assert.deepEqual(keys(FAKE_FINDINGS.stats.by_status), contract["stats.by_status"])
  assert.deepEqual(keys(FAKE_FINDINGS.stats.honeypot), contract["stats.honeypot"])
})

test("summary lines are plain text with no nested objects", () => {
  const lines = summaryLines(FAKE_FINDINGS.stats)
  assert.deepEqual(
    lines.map((l) => [l.label, l.value]),
    [
      ["Open problems", "4"],
      ["Money wasted", "$30.37 / month"],
      ["Waiting for you", "1"],
      ["AI calls today", "7 / 50"],
    ]
  )
  for (const l of lines) assert.ok(!l.value.includes("[object"))
})

test("severity counts skip zeros and keep the order", () => {
  assert.deepEqual(severityCounts(FAKE_FINDINGS.stats), [
    { severity: "critical", count: 1 },
    { severity: "high", count: 2 },
    { severity: "cost", count: 1 },
  ])
})

test("honeypot funnel and missing counters", () => {
  assert.deepEqual(
    honeypotFunnel(FAKE_FINDINGS.stats).map((l) => l.value),
    ["12,480", "37", "9", "3"]
  )
  const empty = { ...FAKE_FINDINGS.stats, honeypot: undefined as never }
  assert.deepEqual(honeypotFunnel(empty).map((l) => l.value), ["0", "0", "0", "0"])
})

test("pending actions are joined with their finding", () => {
  const [row] = pendingWithFinding(FAKE_FINDINGS.pending_actions, FAKE_FINDINGS.findings)
  assert.equal(row.finding?.finding_id, "ec2_idle#i-0def456")
  const [orphan] = pendingWithFinding([{ ...row.action, finding_id: "nope#x" }], FAKE_FINDINGS.findings)
  assert.equal(orphan.finding, undefined)
})

test("names and money", () => {
  assert.equal(displayName({ resource: "sg-1", resource_name: "prod-web-sg" }), "prod-web-sg (sg-1)")
  assert.equal(displayName({ resource: "sg-1", resource_name: null }), "sg-1")
  assert.equal(money(null), "$0.00")
})
