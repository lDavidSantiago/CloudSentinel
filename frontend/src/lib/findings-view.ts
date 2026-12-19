// Pure helpers that turn the findings response into what the panel shows.
// No React here, so they run with `node --test`.
import type { Finding, FindingsStats, PendingAction, Severity } from "@/lib/api"

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "cost"]

export type StatLine = { label: string; value: string; hint?: string }

const n = (v: number | undefined) => (v ?? 0).toLocaleString("en-US")

export function money(v: number | null | undefined) {
  return `$${(v ?? 0).toFixed(2)}`
}

/** "prod-web-sg (sg-0abc123)" when the finding has a readable name, else the resource id. */
export function displayName(f: Pick<Finding, "resource" | "resource_name">) {
  return f.resource_name ? `${f.resource_name} (${f.resource})` : f.resource
}

/** Main numbers of the account, in plain English. */
export function summaryLines(stats: FindingsStats): StatLine[] {
  const open = SEVERITIES.reduce((sum, s) => sum + (stats.by_severity?.[s] ?? 0), 0)
  return [
    { label: "Open problems", value: n(open) },
    { label: "Money wasted", value: `${money(stats.monthly_cost_open)} / month` },
    { label: "Waiting for you", value: n(stats.pending_actions), hint: "fixes the AI proposed" },
    {
      label: "AI calls today",
      value: `${n(stats.ai_calls?.today)} / ${n(stats.ai_calls?.limit)}`,
      hint: "daily limit keeps the cost low",
    },
  ]
}

/** Open problems per severity, only the ones that are not zero. */
export function severityCounts(stats: FindingsStats) {
  return SEVERITIES.map((s) => ({ severity: s, count: stats.by_severity?.[s] ?? 0 })).filter((x) => x.count > 0)
}

/** Honeypot funnel: everything the attackers did -> what needed the AI. */
export function honeypotFunnel(stats: FindingsStats): StatLine[] {
  const h = stats.honeypot ?? { events: 0, incidents: 0, suspicious: 0, ai_calls: 0 }
  return [
    { label: "events", value: n(h.events) },
    { label: "attackers", value: n(h.incidents) },
    { label: "suspicious", value: n(h.suspicious) },
    { label: "AI calls", value: n(h.ai_calls) },
  ]
}

/** Each pending action with the finding it would fix (if it is in the list). */
export function pendingWithFinding(pending: PendingAction[], findings: Finding[]) {
  const byId = new Map(findings.map((f) => [f.finding_id, f]))
  return pending.map((action) => ({ action, finding: byId.get(action.finding_id) }))
}
