import assert from "node:assert/strict"
import { test } from "node:test"
import { computeScore, fixOperation, groupByType, toPanelData } from "./findings.ts"

test("computeScore counts only open and pending, minimum 0", () => {
  assert.equal(computeScore([]), 100)
  assert.equal(
    computeScore([
      { severity: "high", status: "open" },
      { severity: "cost", status: "pending" },
      { severity: "critical", status: "fixed" },
    ]),
    80
  )
  assert.equal(computeScore(Array(5).fill({ severity: "critical", status: "open" })), 0)
})

test("toPanelData reads the old tool shape and computes the score", () => {
  const data = toPanelData({
    total: 12,
    findings: [{ finding_id: "sg_open_ssh#sg-1", type: "sg_open_ssh", severity: "high", status: "open", summary: "SSH open" }],
  })
  assert.equal(data.total, 12)
  assert.equal(data.score, 85)
  assert.equal(data.findings[0].source, "scan")
  assert.equal(data.findings[0].title, "Sg Open Ssh") // no title sent: derived from the type
  assert.deepEqual(data.stats, {})
})

test("toPanelData keeps the findings Lambda score and numeric stats", () => {
  const data = toPanelData({
    score: 40,
    total_matching: 3,
    stats: { pending_actions: 1, note: "x", by_status: { open: 3 }, honeypot: { events: 12, label: "y" } },
    findings: [],
  })
  assert.equal(data.score, 40)
  assert.equal(data.total, 3)
  assert.deepEqual(data.stats, { pending_actions: 1, "honeypot events": 12 })
})

test("groupByType orders groups by worst severity and items inside by severity", () => {
  const f = (type: string, severity: string, id: string) =>
    toPanelData({ findings: [{ finding_id: id, type, severity }] }).findings[0]
  const groups = groupByType([f("cost_idle", "cost", "1"), f("sg", "medium", "2"), f("sg", "critical", "3"), f("iam", "high", "4")])
  assert.deepEqual(groups.map(([t]) => t), ["sg", "iam", "cost_idle"])
  assert.deepEqual(groups[0][1].map((x) => x.finding_id), ["3", "2"])
})

test("fixOperation shows Close SSH only for fixable open findings and Undo only for Guardian fixes", () => {
  const ssh = { type: "sg_open_ssh", action: "fix", status: "open", approved_by: null }
  assert.equal(fixOperation(ssh), "apply")
  assert.equal(fixOperation({ ...ssh, status: "pending" }), "apply")
  assert.equal(fixOperation({ ...ssh, action: "manual" }), null)
  assert.equal(fixOperation({ ...ssh, type: "sg_open_rdp" }), null)
  assert.equal(fixOperation({ ...ssh, status: "fixed", approved_by: "dashboard" }), "undo")
  assert.equal(fixOperation({ ...ssh, status: "fixed", approved_by: null }), null) // closed outside Guardian
})
