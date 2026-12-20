import { useState, useSyncExternalStore } from "react"
import { PanelLeftCloseIcon, PanelLeftOpenIcon, ShieldCheckIcon } from "lucide-react"
import { usePanelRef } from "react-resizable-panels"
import { AgentChat } from "@/components/agent-chat"
import { FindingsPanel } from "@/components/findings-panel"
import { ThemeToggle } from "@/components/theme-toggle"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable"
import { CONFIG } from "@/config"

const desktop = window.matchMedia("(min-width: 1024px)")
const useIsDesktop = () =>
  useSyncExternalStore(
    (cb) => (desktop.addEventListener("change", cb), () => desktop.removeEventListener("change", cb)),
    () => desktop.matches
  )

export default function App() {
  const fake = [!CONFIG.agentUrl && "agent"].filter(Boolean) // findings are always real (DynamoDB)
  const usingFakeData = fake.length > 0
  const isDesktop = useIsDesktop()
  const panelRef = usePanelRef()
  const [open, setOpen] = useState(true)

  function togglePanel() {
    const panel = panelRef.current
    if (!isDesktop || !panel) return setOpen((o) => !o)
    if (panel.isCollapsed()) panel.expand()
    else panel.collapse()
  }

  return (
    <div className="flex min-h-dvh flex-col bg-background text-foreground lg:h-dvh">
      <header className="flex items-center gap-2 border-b bg-card/50 px-4 py-2.5 backdrop-blur">
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={togglePanel}
          aria-label={open ? "Hide findings panel" : "Show findings panel"}
          aria-expanded={open}
          title={open ? "Hide findings" : "Show findings"}
        >
          {open ? <PanelLeftCloseIcon /> : <PanelLeftOpenIcon />}
        </Button>
        <Separator orientation="vertical" className="mx-1 h-5" />
        <ShieldCheckIcon className="size-5" />
        <div className="flex flex-col leading-tight">
          <h1 className="text-sm font-semibold">Guardian</h1>
          <span className="hidden text-xs text-muted-foreground sm:inline">AI investigates, you decide.</span>
        </div>
        <div className="ml-auto flex items-center gap-2">
          {usingFakeData && <Badge variant="outline">Demo {fake.join(" + ")}</Badge>}
          <ThemeToggle />
        </div>
      </header>

      {isDesktop ? (
        <ResizablePanelGroup className="min-h-0 flex-1">
          <ResizablePanel
            panelRef={panelRef}
            collapsible
            collapsedSize={0}
            minSize={300}
            maxSize="60%"
            defaultSize={open ? "40%" : 0}
            onResize={(size) => setOpen(size.inPixels > 0)}
            className="flex min-h-0 flex-col p-4 pr-3"
          >
            {/* inert: when collapsed, keyboard focus must not land on the hidden panel */}
            <div inert={!open} className="flex min-h-0 flex-1 flex-col">
              <FindingsPanel />
            </div>
          </ResizablePanel>
          <ResizableHandle withHandle aria-label="Resize findings panel" />
          <ResizablePanel minSize={360} className="flex min-h-0 flex-col p-4 pl-3">
            <AgentChat />
          </ResizablePanel>
        </ResizablePanelGroup>
      ) : (
        <main className="flex flex-1 flex-col gap-4 p-4">
          {open && <FindingsPanel />}
          <div className="flex h-[80dvh] min-h-0 flex-col">
            <AgentChat />
          </div>
        </main>
      )}
    </div>
  )
}
