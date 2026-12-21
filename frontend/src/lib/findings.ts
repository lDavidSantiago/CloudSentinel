// Turn the list_findings tool result into what the findings panel shows. Pure, so `node --test` can run it.
// Works with both versions of the tool: the old agent_tools Lambda ({total, findings}) and the
// findings Lambda ({score, stats, total_matching, findings}).

export type Severity = "critical" | "high" | "medium" | "low" | "cost"

export type PanelFinding = {
  finding_id: string
  source: string
  type: string
  title: string
  resource: string
  resource_name?: string | null
  severity: Severity
  monthly_cost: number | null
  summary: string | null
  action: string
  status: string
  approved_by: string | null
  created_at: string
}

// Finding types the fix Lambda can change today (approval-fixer MVP).
const FIXABLE_TYPES = new Set(["sg_open_ssh"])

// Which button the card shows: "apply" (close it), "undo" (only for fixes Guardian made,
// because those saved what to restore), or none.
export function fixOperation(f: Pick<PanelFinding, "type" | "action" | "status" | "approved_by">): "apply" | "undo" | null {
  if (!FIXABLE_TYPES.has(f.type)) return null
  if (f.action === "fix" && (f.status === "open" || f.status === "pending")) return "apply"
  if (f.status === "fixed" && f.approved_by === "dashboard") return "undo"
  return null
}

export type PanelData = {
  score: number
  total: number
  findings: PanelFinding[]
  stats: Record<string, number>
}

// product.md: start at 100, subtract per open or pending finding, minimum 0.
const PENALTY: Record<string, number> = { critical: 25, high: 15, medium: 8, low: 3, cost: 5 }

export function computeScore(findings: { severity: string; status: string }[]): number {
  const lost = findings
    .filter((f) => f.status === "open" || f.status === "pending")
    .reduce((sum, f) => sum + (PENALTY[f.severity] ?? 0), 0)
  return Math.max(0, 100 - lost)
}

export function toPanelData(result: Record<string, unknown>): PanelData {
  const raw = Array.isArray(result.findings) ? (result.findings as Record<string, unknown>[]) : []
  const findings: PanelFinding[] = raw.map((f) => ({
    finding_id: String(f.finding_id ?? ""),
    source: String(f.source ?? (f.type === "honeypot_attacker" ? "honeypot" : "scan")),
    type: String(f.type ?? ""),
    // older rows and the old tool have no title: "sg_open_ssh" -> "Sg Open Ssh"
    title:
      typeof f.title === "string" && f.title
        ? f.title
        : String(f.type ?? "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()),
    resource: String(f.resource ?? ""),
    resource_name: typeof f.resource_name === "string" ? f.resource_name : null,
    severity: (String(f.severity ?? "low") as Severity),
    monthly_cost: typeof f.monthly_cost === "number" ? f.monthly_cost : f.monthly_cost != null ? Number(f.monthly_cost) : null,
    summary:
      typeof f.summary === "string"
        ? f.summary
        : typeof (f.explanation as { summary?: unknown } | null)?.summary === "string"
          ? String((f.explanation as { summary: string }).summary)
          : null,
    action: String(f.action ?? ""),
    status: String(f.status ?? ""),
    approved_by: typeof f.approved_by === "string" ? f.approved_by : null,
    created_at: String(f.created_at ?? ""),
  }))
  const total = Number(result.total_matching ?? result.total ?? findings.length)
  const stats: Record<string, number> = {}
  if (result.stats && typeof result.stats === "object") {
    for (const [k, v] of Object.entries(result.stats as Record<string, unknown>)) {
      if (typeof v === "number") stats[k] = v
      // one level of nesting, e.g. honeypot.events -> "honeypot events"; by_* repeat the list
      else if (v && typeof v === "object" && !k.startsWith("by_")) {
        for (const [sub, n] of Object.entries(v as Record<string, unknown>)) {
          if (typeof n === "number") stats[`${k} ${sub}`] = n
        }
      }
    }
  }
  // shortcut: the old tool sends no score and at most 10 findings, so this score can be too high
  // when there are more; the findings Lambda sends the real score.
  const score = typeof result.score === "number" ? result.score : computeScore(findings)
  return { score, total, findings, stats }
}

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "cost"]
const rank = (s: string) => {
  const i = SEVERITY_ORDER.indexOf(s as Severity)
  return i < 0 ? SEVERITY_ORDER.length : i
}

// Group by type; worst severity first inside a group, and groups ordered by their worst finding.
export function groupByType(findings: PanelFinding[]): [string, PanelFinding[]][] {
  const groups = new Map<string, PanelFinding[]>()
  for (const f of findings) groups.set(f.type, [...(groups.get(f.type) ?? []), f])
  const list = [...groups].map(([type, fs]) => {
    fs.sort((a, b) => rank(a.severity) - rank(b.severity) || a.created_at.localeCompare(b.created_at))
    return [type, fs] as [string, PanelFinding[]]
  })
  return list.sort(([ta, a], [tb, b]) => rank(a[0].severity) - rank(b[0].severity) || b.length - a.length || ta.localeCompare(tb))
}
