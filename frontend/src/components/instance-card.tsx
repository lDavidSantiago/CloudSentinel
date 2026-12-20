import { useEffect, useState } from "react"
import { AlertCircleIcon, RefreshCwIcon, ServerIcon } from "lucide-react"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { getInstance, type Instance } from "@/lib/api"
import { cn } from "@/lib/utils"

const STATE_DOT: Record<string, string> = {
  running: "bg-emerald-500",
  stopped: "bg-muted-foreground",
  terminated: "bg-destructive",
}

function since(iso: string | null) {
  if (!iso) return null
  const days = Math.floor((Date.now() - new Date(iso).getTime()) / 86_400_000)
  return days < 1 ? "today" : `${days} day${days === 1 ? "" : "s"} ago`
}

export function InstanceCard() {
  const [data, setData] = useState<Instance | null>(null)
  const [error, setError] = useState("")
  const [loading, setLoading] = useState(false)

  async function load() {
    setLoading(true)
    setError("")
    try {
      setData(await getInstance())
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const state = data?.state ?? "unknown"
  const ssmOnline = data?.ssm?.ping_status === "Online"
  const rows: [string, string | null | undefined][] = data
    ? [
        ["Type", [data.instance_type, data.architecture].filter(Boolean).join(" · ")],
        ["Zone", data.availability_zone],
        ["OS", data.ssm?.platform ?? data.platform],
        ["Public IP", data.public_ip ?? "none"],
        ["Private IP", data.private_ip],
        ["Launched", since(data.launch_time)],
        ["Security groups", data.security_groups.map((g) => g.name || g.id).join(", ") || "none"],
      ]
    : []

  return (
    <Card size="sm">
      <CardHeader>
        <CardDescription className="flex items-center gap-1.5">
          <ServerIcon className="size-3.5" /> Audited instance
        </CardDescription>
        <CardTitle className="flex flex-wrap items-center gap-2">
          <span>{data ? (data.name ?? "Unnamed instance") : error ? "Unavailable" : "Loading..."}</span>
          {data && <span className="font-mono text-xs font-normal text-muted-foreground">{data.instance_id}</span>}
        </CardTitle>
        <CardAction>
          <Button variant="ghost" size="icon-sm" onClick={load} disabled={loading} aria-label="Refresh instance">
            <RefreshCwIcon className={loading ? "animate-spin" : ""} />
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {error && (
          <Alert variant="destructive">
            <AlertCircleIcon />
            <AlertTitle>Could not load the instance</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {!data && !error && (
          <div className="flex flex-col gap-2" aria-busy="true" aria-label="Loading instance">
            <Skeleton className="h-5 w-40" />
            <Skeleton className="h-24 w-full" />
          </div>
        )}
        {data && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant="outline" className="gap-1.5">
                <span aria-hidden className={cn("size-2 rounded-full", STATE_DOT[state] ?? "bg-amber-500")} />
                {state}
              </Badge>
              <Badge variant={ssmOnline ? "outline" : "destructive"}>
                SSM {data.ssm?.ping_status ?? data.ssm?.error ?? "not registered"}
              </Badge>
              {data.honeypot && <Badge variant="secondary">honeypot</Badge>}
            </div>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
              {rows.map(([label, value]) => (
                <div key={label} className="contents">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="min-w-0 truncate" title={value ?? undefined}>
                    {value || "—"}
                  </dd>
                </div>
              ))}
            </dl>
          </>
        )}
      </CardContent>
    </Card>
  )
}
