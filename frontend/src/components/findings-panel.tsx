import { useEffect, useState } from "react"
import { RefreshCwIcon } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { getFindings, type FindingsResponse } from "@/lib/api"
import {
  displayName,
  honeypotFunnel,
  money,
  pendingWithFinding,
  severityCounts,
  summaryLines,
} from "@/lib/findings-view"

// Every string below is rendered as text (React escapes it). Honeypot data was written
// by attackers: never render it as HTML.
const SEVERITY_BADGE = {
  critical: "destructive",
  high: "destructive",
  medium: "secondary",
  low: "outline",
  cost: "outline",
} as const

function scoreColor(score: number) {
  if (score >= 80) return "text-emerald-600 dark:text-emerald-400"
  if (score >= 50) return "text-amber-600 dark:text-amber-400"
  return "text-destructive"
}

export function FindingsPanel() {
  const [data, setData] = useState<FindingsResponse | null>(null)
  const [error, setError] = useState("")
  const [loading, setLoading] = useState(false)

  async function load() {
    setLoading(true)
    setError("")
    try {
      setData(await getFindings())
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  // The findings Lambda already sorts by severity, then by date.
  const findings = data?.findings ?? []
  const pending = data ? pendingWithFinding(data.pending_actions, data.findings) : []

  return (
    // shrink-0 on children: the panel scrolls as a whole instead of squashing the cards.
    <section className="flex min-h-0 flex-col gap-4 overflow-y-auto pb-2 [&>*]:shrink-0">
      <Card>
        <CardHeader>
          <CardDescription>Account score</CardDescription>
          <CardTitle className={`text-5xl font-semibold tabular-nums ${scoreColor(data?.score ?? 100)}`}>
            {data ? data.score : "—"}
            <span className="text-base font-normal text-muted-foreground"> / 100</span>
          </CardTitle>
        </CardHeader>
        {data?.stats && (
          <CardContent className="flex flex-col gap-3 text-sm">
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
              {summaryLines(data.stats).map((s) => (
                <div key={s.label} title={s.hint}>
                  <dt className="text-muted-foreground">{s.label}</dt>
                  <dd className="font-medium tabular-nums">{s.value}</dd>
                </div>
              ))}
            </dl>
            {severityCounts(data.stats).length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {severityCounts(data.stats).map(({ severity, count }) => (
                  <Badge key={severity} variant={SEVERITY_BADGE[severity]}>
                    {count} {severity}
                  </Badge>
                ))}
              </div>
            )}
          </CardContent>
        )}
      </Card>

      {data?.stats && (
        <Card size="sm">
          <CardHeader>
            <CardTitle className="text-sm">Real attacks today (honeypot)</CardTitle>
            <CardDescription>Only the suspicious attackers are sent to the AI.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-muted-foreground">
            {honeypotFunnel(data.stats).map((s, i) => (
              <span key={s.label}>
                {i > 0 && <span aria-hidden="true">→ </span>}
                <span className="font-medium text-foreground tabular-nums">{s.value}</span> {s.label}
              </span>
            ))}
          </CardContent>
        </Card>
      )}

      {pending.length > 0 && (
        <div className="flex flex-col gap-2">
          <h2 className="text-sm font-medium">Waiting for your approval ({pending.length})</h2>
          <ul className="flex flex-col gap-2">
            {pending.map(({ action, finding }) => (
              <li key={action.action_id}>
                <Card size="sm">
                  <CardHeader>
                    <CardTitle className="font-mono text-sm break-all">
                      {finding ? `${finding.type} · ${displayName(finding)}` : action.finding_id}
                    </CardTitle>
                    {action.reason && <CardDescription>{action.reason}</CardDescription>}
                  </CardHeader>
                  <CardContent className="text-xs text-muted-foreground">
                    Proposed by {action.proposed_by ?? "agent"} · {action.created_at}
                  </CardContent>
                </Card>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="flex items-center justify-between">
        <h2 className="text-sm font-medium">Findings ({findings.length})</h2>
        <Button variant="ghost" size="sm" onClick={load} disabled={loading}>
          <RefreshCwIcon className={loading ? "animate-spin" : ""} />
          Refresh
        </Button>
      </div>

      {error && <p className="text-sm text-destructive">{error}</p>}

      <ul className="flex flex-col gap-3">
        {findings.map((f) => (
          <li key={f.finding_id}>
            <Card size="sm" className={f.status === "fixed" || f.status === "blocked" ? "opacity-60" : ""}>
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={SEVERITY_BADGE[f.severity] ?? "outline"}>{f.severity}</Badge>
                  <Badge variant="outline">{f.source}</Badge>
                  <span className="text-xs text-muted-foreground">{f.status}</span>
                </div>
                <CardTitle className="font-mono text-sm break-all">
                  {f.type} · {displayName(f)}
                </CardTitle>
                {f.explanation && <CardDescription>{f.explanation.summary}</CardDescription>}
              </CardHeader>
              {(f.explanation || f.monthly_cost != null) && (
                <CardContent className="text-sm text-muted-foreground">
                  {f.explanation && <p>{f.explanation.fix_steps}</p>}
                  {f.monthly_cost != null && (
                    <p className="font-medium text-foreground">{money(f.monthly_cost)} / month</p>
                  )}
                </CardContent>
              )}
            </Card>
          </li>
        ))}
      </ul>
    </section>
  )
}
