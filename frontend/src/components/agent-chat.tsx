import { Fragment, useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from "react"
import {
  ArrowUpIcon,
  BrainIcon,
  ShieldCheckIcon,
  TriangleAlertIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react"
import { Bubble, BubbleContent } from "@/components/ui/bubble"
import { Button } from "@/components/ui/button"
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { CodeBlock, CodeBlockContent } from "@/components/ui/code-block"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupTextarea,
} from "@/components/ui/input-group"
import { Markdown } from "@/components/markdown"
import { Message, MessageContent } from "@/components/ui/message"
import {
  MessageScroller,
  MessageScrollerButton,
  MessageScrollerContent,
  MessageScrollerItem,
  MessageScrollerProvider,
  MessageScrollerViewport,
} from "@/components/ui/message-scroller"
import {
  Trace,
  TraceCollapsible,
  TraceCollapsibleContent,
  TraceCollapsibleTrigger,
  TraceIcon,
  TraceLine,
  TraceTitle,
} from "@/components/ui/trace"
import { approveAction, getTools, streamAgent, type FixResult } from "@/lib/api"
import { commandPrompt, parseCommand, suggestTools } from "@/lib/commands"
import { applyEvent, endStream, proposalOf, type Part, type Proposal, type ToolInfo } from "@/lib/stream"

type ChatMessage = { id: string; role: "user" | "assistant"; parts: Part[] }

const SUGGESTIONS = [
  "What should I fix first?",
  "Who is attacking my honeypot?",
  "How much money am I wasting?",
]

const json = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v, null, 2))

function ToolTrace({ part }: { part: Extract<Part, { type: "tool" }> }) {
  const title = { running: "Running", done: "Ran", error: "Failed to run" }[part.status]
  return (
    <Trace>
      <TraceCollapsible>
        <TraceCollapsibleTrigger>
          <TraceLine status={part.status === "done" ? undefined : part.status}>
            <TraceIcon>
              <WrenchIcon />
            </TraceIcon>
            <TraceTitle>
              {title} <span className="font-mono">{part.name}</span>
            </TraceTitle>
          </TraceLine>
        </TraceCollapsibleTrigger>
        <TraceCollapsibleContent className="flex flex-col gap-2">
          {part.input !== undefined && (
            <CodeBlock size="sm">
              <CodeBlockContent wrap className="max-h-48">
                {json(part.input)}
              </CodeBlockContent>
            </CodeBlock>
          )}
          {part.output !== undefined && (
            <CodeBlock size="sm" variant={part.status === "error" ? "destructive" : "default"}>
              <CodeBlockContent wrap className="max-h-64">
                {json(part.output)}
              </CodeBlockContent>
            </CodeBlock>
          )}
        </TraceCollapsibleContent>
      </TraceCollapsible>
    </Trace>
  )
}

function ReasoningTrace({ part }: { part: Extract<Part, { type: "reasoning" }> }) {
  return (
    <Trace>
      <TraceCollapsible>
        <TraceCollapsibleTrigger>
          <TraceLine status={part.done ? undefined : "running"}>
            <TraceIcon>
              <BrainIcon />
            </TraceIcon>
            <TraceTitle>{part.done ? "Thought" : "Thinking"}</TraceTitle>
          </TraceLine>
        </TraceCollapsibleTrigger>
        <TraceCollapsibleContent className="whitespace-pre-wrap">{part.text}</TraceCollapsibleContent>
      </TraceCollapsible>
    </Trace>
  )
}

function ErrorTrace({ part }: { part: Extract<Part, { type: "error" }> }) {
  return (
    <Trace role="alert">
      <TraceCollapsible>
        <TraceCollapsibleTrigger>
          <TraceLine status="error">
            <TraceIcon>
              <TriangleAlertIcon />
            </TraceIcon>
            <TraceTitle>{part.message}</TraceTitle>
          </TraceLine>
        </TraceCollapsibleTrigger>
        <TraceCollapsibleContent className="flex flex-col gap-1 text-sm">
          {part.detail && (
            <span>
              Reason: <span className="font-mono text-foreground">{part.detail}</span>
            </span>
          )}
          <span>Earlier steps of this reply are shown above. Try again, or check the agent logs.</span>
        </TraceCollapsibleContent>
      </TraceCollapsible>
    </Trace>
  )
}

// The human approval step for an agent proposal: nothing changes in AWS until Approve is pressed.
function ApprovalCard({ proposal }: { proposal: Proposal }) {
  const [state, setState] = useState<"waiting" | "busy" | "done" | "manual" | "error">("waiting")
  const [error, setError] = useState("")
  const [result, setResult] = useState<FixResult | null>(null)

  async function approve() {
    setState("busy")
    setError("")
    try {
      const res = await approveAction(proposal.action_id)
      setResult(res)
      setState(res.result === "manual" ? "manual" : "done")
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      setState("error")
    }
  }

  const group = proposal.group
  const title = {
    waiting: "Waiting on your approval",
    busy: "Applying the change...",
    done: `Done: SSH closed on ${group}`,
    manual: "Guardian can't do this safely anymore",
    error: "The change was not applied",
  }[state]
  const removed = result?.revoked_rules ?? []

  return (
    <div role="region" aria-label="Approval" className="flex flex-col gap-2 rounded-lg border bg-muted/40 p-3 text-sm">
      <TraceLine status={state === "busy" ? "running" : state === "error" || state === "manual" ? "error" : undefined}>
        <TraceIcon>
          <ShieldCheckIcon />
        </TraceIcon>
        <TraceTitle className="font-medium text-foreground">{title}</TraceTitle>
      </TraceLine>
      {state === "done" ? (
        <div className="flex flex-col gap-1">
          <p className="text-muted-foreground">Summary of the changes Guardian made:</p>
          <ul className="list-disc pl-5">
            {removed.length === 0 && <li>Nothing to remove: SSH was already closed.</li>}
            {removed.map((r) => (
              <li key={r.rule_id}>
                Removed rule <span className="font-mono">{r.rule_id}</span> (TCP {r.from_port} from {r.cidr})
              </li>
            ))}
            <li>Every other rule was left as it was. Undo is in the findings panel.</li>
          </ul>
        </div>
      ) : state === "manual" ? (
        <ol className="list-decimal pl-5 text-muted-foreground">
          {(result?.manual_steps ?? []).map((s, i) => (
            <li key={i}>{s}</li>
          ))}
        </ol>
      ) : (
        <>
          {proposal.open_ports.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <p className="text-muted-foreground">
                Open to the internet on <span className="font-medium text-foreground">{group}</span>:{" "}
                {proposal.open_ports.length} {proposal.open_ports.length === 1 ? "port" : "ports"}
              </p>
              <ul className="flex flex-col gap-1.5">
                {proposal.open_ports.map((o, i) => (
                  <li key={i} className="flex gap-3 rounded-md border bg-background px-2.5 py-1.5">
                    <span className="w-16 shrink-0 font-mono font-medium tabular-nums">
                      {o.port}
                      <span className="block text-xs font-normal text-muted-foreground">{o.protocol}</span>
                    </span>
                    <span className="min-w-0 flex-1">
                      {o.risk}
                      <span className="block text-xs text-muted-foreground">
                        from {o.source}
                        {o.closes ? " · Guardian will close this" : " · stays open"}
                      </span>
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <p className="text-muted-foreground">If you approve, Guardian will:</p>
          <ol className="list-decimal pl-5">
            {proposal.steps.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ol>
          {error && <p className="text-destructive">{error}</p>}
          <div>
            <Button size="sm" onClick={approve} disabled={state === "busy"}>
              {state === "busy" ? "Working..." : state === "error" ? "Try again" : "Approve"}
            </Button>
          </div>
        </>
      )}
    </div>
  )
}

// Nothing visibly moving: no text yet, or a finished tool/thought while the model writes the next step.
function isWaiting(parts: Part[]) {
  const last = parts.at(-1)
  if (!last) return true
  if (last.type === "tool") return last.status !== "running"
  if (last.type === "reasoning") return last.done
  return false
}

function ToolList({ tools, error }: { tools: ToolInfo[] | null; error: string }) {
  const title = error ? "Tools unavailable" : tools ? `${tools.length} tools available` : "Loading tools..."
  return (
    <Trace className="border-b px-2 pb-2">
      <TraceCollapsible>
        <TraceCollapsibleTrigger>
          <TraceLine status={error ? "error" : tools ? undefined : "running"}>
            <TraceIcon>
              <WrenchIcon />
            </TraceIcon>
            <TraceTitle>{title}</TraceTitle>
          </TraceLine>
        </TraceCollapsibleTrigger>
        <TraceCollapsibleContent>
          {error ? (
            <p className="text-sm text-destructive">{error}</p>
          ) : (
            <ul className="flex flex-col gap-1.5 text-sm">
              {tools?.map((t) => (
                <li key={t.name}>
                  <span className="font-mono text-foreground">/{t.name}</span>
                  {t.description && <span> · {t.description}</span>}
                </li>
              ))}
              <li className="text-xs">Type / in the message box to run one.</li>
            </ul>
          )}
        </TraceCollapsibleContent>
      </TraceCollapsible>
    </Trace>
  )
}

export function AgentChat() {
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const lastId = messages.at(-1)?.id
  const [text, setText] = useState("")
  const [streaming, setStreaming] = useState(false)
  // AgentCore needs a session id of at least 33 characters; a UUID has 36.
  const [sessionId] = useState(() => crypto.randomUUID())
  const [tools, setTools] = useState<ToolInfo[] | null>(null)
  const [toolsError, setToolsError] = useState("")
  const [active, setActive] = useState(0) // highlighted row in the / menu
  const [menuClosed, setMenuClosed] = useState(false) // Escape hides the menu until the text changes

  useEffect(() => {
    getTools()
      .then(setTools)
      .catch((e) => setToolsError(e instanceof Error ? e.message : String(e)))
  }, [])

  const suggestions = menuClosed ? [] : suggestTools(text, tools ?? [])
  const command = parseCommand(text, tools ?? [])

  function changeText(value: string) {
    setText(value)
    setActive(0)
    setMenuClosed(false)
  }

  const textareaRef = useRef<HTMLTextAreaElement>(null)

  function pickTool(tool: ToolInfo) {
    changeText(`/${tool.name} `)
    textareaRef.current?.focus()
  }

  async function send(message: string) {
    const trimmed = message.trim()
    if (!trimmed || streaming) return
    const cmd = parseCommand(trimmed, tools ?? [])
    const prompt = cmd ? commandPrompt(cmd.tool, cmd.rest) : trimmed
    const replyId = crypto.randomUUID()
    setText("")
    setStreaming(true)
    setMessages((m) => [
      ...m,
      { id: crypto.randomUUID(), role: "user", parts: [{ type: "text", text: trimmed }] },
      { id: replyId, role: "assistant", parts: [] },
    ])
    const update = (fn: (parts: Part[]) => Part[]) =>
      setMessages((m) => m.map((msg) => (msg.id === replyId ? { ...msg, parts: fn(msg.parts) } : msg)))
    try {
      await streamAgent(prompt, sessionId, (ev) => update((parts) => applyEvent(parts, ev)))
    } catch (e) {
      const reason = e instanceof Error ? e.message : String(e)
      const network = e instanceof TypeError // fetch throws TypeError when the request never reaches the agent
      update((parts) =>
        applyEvent(parts, {
          type: "error",
          message: network ? "Could not reach the agent." : reason,
          detail: network ? reason : undefined,
        })
      )
    } finally {
      update(endStream)
      setStreaming(false)
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault()
    send(text)
  }

  function onKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (suggestions.length > 0) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault()
        const step = e.key === "ArrowDown" ? 1 : -1
        setActive((i) => (i + step + suggestions.length) % suggestions.length)
        return
      }
      if (e.key === "Enter" || e.key === "Tab") {
        e.preventDefault()
        pickTool(suggestions[Math.min(active, suggestions.length - 1)])
        return
      }
      if (e.key === "Escape") {
        e.preventDefault()
        setMenuClosed(true)
        return
      }
    }
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault()
      e.currentTarget.form?.requestSubmit()
    }
  }

  return (
    <section className="flex min-h-0 flex-1 flex-col gap-3 rounded-xl border bg-card p-3">
      <ToolList tools={tools} error={toolsError} />
      <MessageScrollerProvider autoScroll>
        <MessageScroller className="relative min-h-0 flex-1">
          <MessageScrollerViewport>
            <MessageScrollerContent className="p-2">
              {messages.length === 0 && (
                <Empty className="m-auto max-w-md">
                  <EmptyHeader>
                    <EmptyTitle>Ask Guardian about your account</EmptyTitle>
                    <EmptyDescription>
                      It can only read and propose fixes; you approve them. Type / to run a tool.
                    </EmptyDescription>
                  </EmptyHeader>
                  <EmptyContent className="grid w-full gap-2">
                    {SUGGESTIONS.map((s) => (
                      <Button key={s} variant="outline" className="justify-start" onClick={() => send(s)}>
                        {s}
                      </Button>
                    ))}
                  </EmptyContent>
                </Empty>
              )}
              {messages.map((msg) => (
                <MessageScrollerItem key={msg.id} messageId={msg.id} scrollAnchor={msg.role === "user"}>
                  {msg.role === "user" ? (
                    <Message align="end">
                      <MessageContent>
                        <Bubble align="end" variant="muted">
                          <BubbleContent className="whitespace-pre-wrap">
                            {msg.parts.map((p) => (p.type === "text" ? p.text : "")).join("")}
                          </BubbleContent>
                        </Bubble>
                      </MessageContent>
                    </Message>
                  ) : (
                    <Message>
                      <MessageContent className="gap-2">
                        {msg.parts.map((p, i) =>
                          p.type === "tool" ? (
                            <Fragment key={p.id}>
                              <ToolTrace part={p} />
                              {(() => {
                                const proposal = proposalOf(p)
                                return proposal && <ApprovalCard proposal={proposal} />
                              })()}
                            </Fragment>
                          ) : p.type === "reasoning" ? (
                            <ReasoningTrace key={i} part={p} />
                          ) : p.type === "error" ? (
                            <ErrorTrace key={i} part={p} />
                          ) : (
                            <Markdown
                              key={i}
                              streaming={streaming && msg.id === lastId && i === msg.parts.length - 1}
                            >
                              {p.text}
                            </Markdown>
                          )
                        )}
                        {streaming && msg.id === lastId && isWaiting(msg.parts) && (
                          <TraceLine status="running" role="status">
                            <TraceTitle>
                              {msg.parts.length === 0 ? "Guardian is typing..." : "Guardian is thinking..."}
                            </TraceTitle>
                          </TraceLine>
                        )}
                      </MessageContent>
                    </Message>
                  )}
                </MessageScrollerItem>
              ))}
            </MessageScrollerContent>
          </MessageScrollerViewport>
          <MessageScrollerButton />
        </MessageScroller>
      </MessageScrollerProvider>

      <form onSubmit={onSubmit} className="relative flex flex-col gap-2">
        {suggestions.length > 0 && (
          <ul
            id="tool-menu"
            role="listbox"
            aria-label="Tools"
            className="absolute inset-x-0 bottom-full z-20 mb-2 max-h-64 overflow-y-auto rounded-lg border bg-popover p-1 text-popover-foreground shadow-lg"
          >
            {suggestions.map((t, i) => (
              <li
                key={t.name}
                id={`tool-option-${t.name}`}
                role="option"
                aria-selected={i === active}
                onMouseDown={(e) => e.preventDefault()} // keep focus in the textarea
                onClick={() => pickTool(t)}
                onMouseEnter={() => setActive(i)}
                className="flex cursor-pointer flex-col gap-0.5 rounded-md px-2 py-1.5 text-sm aria-selected:bg-muted"
              >
                <span className="font-mono">/{t.name}</span>
                {t.description && (
                  <span className="line-clamp-1 text-xs text-muted-foreground">{t.description}</span>
                )}
              </li>
            ))}
          </ul>
        )}

        {command && (
          <div className="flex items-start gap-3 rounded-lg border bg-muted/40 p-3 text-sm">
            <WrenchIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
            <div className="min-w-0 flex-1">
              <p className="font-mono font-medium">{command.tool.name}</p>
              {command.tool.description && <p className="text-muted-foreground">{command.tool.description}</p>}
              <p className="mt-1 text-xs text-muted-foreground">
                Guardian will call this tool. Add details after the name if you want (optional).
              </p>
            </div>
            <button
              type="button"
              onClick={() => changeText("")}
              aria-label={`Remove ${command.tool.name}`}
              className="rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              <XIcon className="size-4" />
            </button>
          </div>
        )}

        <InputGroup>
          <InputGroupTextarea
            ref={textareaRef}
            value={text}
            onChange={(e) => changeText(e.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Ask Guardian about your account, or type / for tools..."
            aria-label="Message"
            role="combobox"
            aria-expanded={suggestions.length > 0}
            aria-controls="tool-menu"
            aria-autocomplete="list"
            aria-activedescendant={
              suggestions.length > 0 ? `tool-option-${suggestions[Math.min(active, suggestions.length - 1)].name}` : undefined
            }
            className="p-3"
          />
          <InputGroupAddon align="block-end">
            <InputGroupButton
              type="submit"
              size="icon-sm"
              variant="default"
              className="ml-auto rounded-full"
              disabled={!text.trim() || streaming}
              aria-label="Send"
            >
              <ArrowUpIcon />
            </InputGroupButton>
          </InputGroupAddon>
        </InputGroup>
      </form>
    </section>
  )
}
