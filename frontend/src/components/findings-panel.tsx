import { useEffect, useState } from "react"
import { AlertCircleIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react"
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion"
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"
import { InstanceCard } from "@/components/instance-card"
import { Progress } from "@/components/ui/progress"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { CONFIG } from "@/config"
import { getFindings, runFix } from "@/lib/api"
import { fixOperation, groupByType, SEVERITY_ORDER, type PanelData, type PanelFinding } from "@/lib/findings"
import { cn } from "@/lib/utils"

// Only the severities that need action now get color.
const severityText = (s: string) =>
  s === "critical" || s === "high" ? "text-destructive" : "text-muted-foreground"

function scoreLevel(score: number) {
  if (score >= 80) return { label: "Healthy", text: "" }
  if (score >= 50) return { label: "At risk", text: "" }
  return { label: "Critical", text: "text-destructive" }
}

const label = (s: string) => s.replace(/_/g, " ")

function ScoreCard({ data, loading, onRefresh }: { data: PanelData | null; loading: boolean; onRefresh: () => void }) {
  const level = data ? scoreLevel(data.score) : null
  const stats = Object.entries(data?.stats ?? {})
  return (
    <Card size="sm">
      <CardHeader>
        <CardDescription>Security score</CardDescription>
        <CardTitle className="flex items-baseline gap-2">
          {data ? (
            <span className={cn("text-4xl font-semibold tabular-nums", level?.text)}>{data.score}</span>
          ) : (
            <Skeleton className="h-9 w-16" />
          )}
          <span className="text-sm font-normal text-muted-foreground">/ 100</span>
          {level && (
            <span className={cn("ml-1 text-sm font-normal text-muted-foreground", level.text)}>{level.label}</span>
          )}
        </CardTitle>
        <CardAction>
          <Button variant="ghost" size="icon-sm" onClick={onRefresh} disabled={loading} aria-label="Refresh findings">
            <RefreshCwIcon className={loading ? "animate-spin" : ""} />
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent>
        <Progress value={data?.score ?? 0} aria-label="Security score" />
      </CardContent>
      {stats.length > 0 && (
        <CardFooter className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {stats.map(([k, v]) => (
            <span key={k}>
              <span className="font-medium text-foreground tabular-nums">{v.toLocaleString()}</span> {label(k)}
            </span>
          ))}
        </CardFooter>
      )}
    </Card>
  )
}

function FindingRow({ f, onFixed }: { f: PanelFinding; onFixed: () => void }) {
  return (
    <li className="flex flex-col gap-1 border bg-card px-3 py-2.5">
      <div className="flex min-w-0 items-center gap-2">
        <span className="min-w-0 flex-1 truncate text-sm font-medium" title={f.resource}>
          {f.resource_name || f.resource}
        </span>
        <span className={cn("shrink-0 text-xs font-medium capitalize", severityText(f.severity))}>{f.severity}</span>
      </div>
      {f.summary && <p className="line-clamp-2 text-xs text-muted-foreground">{f.summary}</p>}
      <div className="flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
        <span>{f.source}</span>
        <span aria-hidden>·</span>
        <span>{f.status}</span>
        {f.monthly_cost != null && (
          <>
            <span aria-hidden>·</span>
            <span className="font-medium text-foreground tabular-nums">${f.monthly_cost.toFixed(2)}/mo</span>
          </>
        )}
      </div>
      <FixControls finding={f} onDone={onFixed} />
    </li>
  )
}

type ListProps = { data: PanelData | null; loading: boolean; error: string; onRetry: () => void }

function FindingsList({ data, loading, error, onRetry }: ListProps) {
  const [filter, setFilter] = useState<string[]>([])
  const findings = data?.findings ?? []
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length]))
  const groups = groupByType(filter.length ? findings.filter((f) => filter.includes(f.severity)) : findings)

  if (error)
    return (
      <Alert variant="destructive">
        <AlertCircleIcon />
        <AlertTitle>Could not load findings</AlertTitle>
        <AlertDescription>{error}</AlertDescription>
        <AlertAction>
          <Button variant="outline" size="sm" onClick={onRetry} disabled={loading}>
            Retry
          </Button>
        </AlertAction>
      </Alert>
    )

  if (!data)
    return (
      <div className="flex flex-col gap-2" aria-busy="true" aria-label="Loading findings">
        {[0, 1, 2].map((i) => (
          <Skeleton key={i} className="h-16 w-full" />
        ))}
      </div>
    )

  if (findings.length === 0)
    return (
      <Empty className="border border-dashed">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <ShieldCheckIcon />
          </EmptyMedia>
          <EmptyTitle>No findings</EmptyTitle>
          <EmptyDescription>Nothing open in DynamoDB. Run a scan to look for problems.</EmptyDescription>
        </EmptyHeader>
      </Empty>
    )

  return (
    <div className="flex flex-col gap-3">
      <ToggleGroup
        multiple
        value={filter}
        onValueChange={setFilter}
        variant="outline"
        size="sm"
        spacing={1}
        className="flex-wrap"
        aria-label="Filter by severity"
      >
        {SEVERITY_ORDER.filter((s) => counts[s] > 0).map((s) => (
          <ToggleGroupItem
            key={s}
            value={s}
            className="gap-1.5 capitalize data-pressed:border-foreground/40 data-pressed:bg-muted"
          >
            {s}
            <span className="text-muted-foreground tabular-nums">{counts[s]}</span>
          </ToggleGroupItem>
        ))}
      </ToggleGroup>

      {data.total > findings.length && (
        <p className="text-xs text-muted-foreground">
          Showing {findings.length} of {data.total} findings.
        </p>
      )}

      {/* key: open every group again when the set of types changes */}
      <Accordion key={groups.map(([t]) => t).join()} multiple defaultValue={groups.map(([t]) => t)}>
        {groups.map(([type, items]) => (
          <AccordionItem key={type} value={type}>
            <AccordionTrigger>
              <span className="flex min-w-0 items-center gap-2">
                <span className="truncate text-sm font-medium">{items[0].title || "Other"}</span>
                <span className="hidden truncate font-mono text-xs text-muted-foreground sm:inline">{type}</span>
                <Badge variant="secondary" className="tabular-nums">
                  {items.length}
                </Badge>
              </span>
            </AccordionTrigger>
            <AccordionContent>
              <ul className="flex flex-col gap-2">
                {items.map((f) => (
                  <FindingRow key={f.finding_id} f={f} onFixed={onRetry} />
                ))}
              </ul>
            </AccordionContent>
          </AccordionItem>
        ))}
      </Accordion>
    </div>
  )
}

const CONFIRM = {
  apply: "Close SSH (port 22) to the internet on this security group? You can undo it later.",
  undo: "Open SSH (port 22) to the internet again on this security group?",
}

// The human approval step: the AI never calls fix, only this button does.
function FixControls({ finding, onDone }: { finding: PanelFinding; onDone: () => void }) {
  const operation = fixOperation(finding)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState("")
  const [steps, setSteps] = useState<string[]>([])
  if (!CONFIG.fixUrl || !operation) return null

  async function run(op: "apply" | "undo") {
    if (!window.confirm(CONFIRM[op])) return
    setBusy(true)
    setError("")
    setSteps([])
    try {
      const res = await runFix(finding.finding_id, op)
      if (res.result === "manual") setSteps(res.manual_steps ?? [])
      else onDone()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex flex-col gap-2 pt-1 text-xs">
      <div>
        <Button
          size="sm"
          variant={operation === "apply" ? "default" : "outline"}
          disabled={busy}
          onClick={() => run(operation)}
        >
          {busy ? "Working…" : operation === "apply" ? "Close SSH" : "Undo fix"}
        </Button>
      </div>
      {error && <p className="text-destructive">Fix failed: {error}</p>}
      {steps.length > 0 && (
        <div>
          <p className="font-medium">Guardian can't close this safely by itself. Do it by hand:</p>
          <ol className="list-decimal pl-5 text-muted-foreground">
            {steps.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ol>
        </div>
      )}
    </div>
  )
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

  return (
    <section className="flex min-h-0 flex-col gap-4 overflow-y-auto pr-1 *:shrink-0">
      <ScoreCard data={data} loading={loading} onRefresh={load} />
      <Tabs defaultValue="findings">
        <TabsList className="w-full">
          <TabsTrigger value="findings">
            Findings
            {data && (
              <Badge variant="secondary" className="tabular-nums">
                {data.total}
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="instance">Instance</TabsTrigger>
        </TabsList>
        <TabsContent value="findings" className="pt-2">
          <FindingsList data={data} loading={loading} error={error} onRetry={load} />
        </TabsContent>
        {/* keepMounted: switching tabs must not refetch the instance */}
        <TabsContent value="instance" keepMounted className="pt-2 data-hidden:hidden">
          <InstanceCard />
        </TabsContent>
      </Tabs>
    </section>
  )
}
