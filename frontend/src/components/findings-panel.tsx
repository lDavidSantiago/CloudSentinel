import { useEffect, useState } from "react"
import { RefreshCwIcon } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { InstanceCard } from "@/components/instance-card"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { getFindings } from "@/lib/api"
import type { PanelData, Severity } from "@/lib/findings"

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "cost"]
const SEVERITY_BADGE: Record<string, "destructive" | "secondary" | "outline"> = {
  critical: "destructive",
  high: "destructive",
  medium: "secondary",
  low: "outline",
  cost: "outline",
}

function scoreColor(score: number) {
  if (score >= 80) return "text-emerald-600 dark:text-emerald-400"
  if (score >= 50) return "text-amber-600 dark:text-amber-400"
  return "text-destructive"
}

export function FindingsPanel() {
  const [data, setData] = useState<PanelData | null>(null)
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

  const findings = [...(data?.findings ?? [])].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      a.created_at.localeCompare(b.created_at)
  )
  const stats = Object.entries(data?.stats ?? {})

  return (
    <section className="flex min-h-0 flex-col gap-4 overflow-y-auto *:shrink-0">
      <Card>
        <CardHeader>
          <CardDescription>Account score</CardDescription>
          <CardTitle
            className={`text-5xl font-semibold tabular-nums ${data ? scoreColor(data.score) : "text-muted-foreground"}`}
          >
            {data ? data.score : "—"}
            <span className="text-base font-normal text-muted-foreground"> / 100</span>
          </CardTitle>
        </CardHeader>
        {stats.length > 0 && (
          <CardContent className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-muted-foreground">
            {stats.map(([k, v]) => (
              <span key={k}>
                <span className="font-medium text-foreground tabular-nums">{v.toLocaleString()}</span>{" "}
                {k.replace(/_/g, " ")}
              </span>
            ))}
          </CardContent>
        )}
      </Card>

      <InstanceCard />

      <div className="flex items-center justify-between">
        <h2 className="text-sm font-medium">
          Findings ({data ? data.total : "…"})
          {data && data.total > findings.length && (
            <span className="font-normal text-muted-foreground"> · showing {findings.length}</span>
          )}
        </h2>
        <Button variant="ghost" size="sm" onClick={load} disabled={loading}>
          <RefreshCwIcon className={loading ? "animate-spin" : ""} />
          Refresh
        </Button>
      </div>

      {error && <p className="text-sm text-destructive">Could not load findings: {error}</p>}
      {data && findings.length === 0 && (
        <p className="rounded-lg border border-dashed p-4 text-center text-sm text-muted-foreground">
          No findings in DynamoDB. Run a scan to look for problems.
        </p>
      )}

      <ul className="flex flex-col gap-3 pb-2">
        {findings.map((f) => (
          <li key={f.finding_id}>
            <Card size="sm">
              <CardHeader>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={SEVERITY_BADGE[f.severity] ?? "outline"}>{f.severity}</Badge>
                  <Badge variant="outline">{f.source}</Badge>
                  <span className="text-xs text-muted-foreground">{f.status}</span>
                </div>
                <CardTitle className="font-mono text-sm break-all">
                  {f.type} · {f.resource_name || f.resource}
                </CardTitle>
                {f.summary && <CardDescription>{f.summary}</CardDescription>}
              </CardHeader>
              {f.monthly_cost != null && (
                <CardContent className="text-sm font-medium">${f.monthly_cost.toFixed(2)} / month</CardContent>
              )}
            </Card>
          </li>
        ))}
      </ul>
    </section>
  )
}
