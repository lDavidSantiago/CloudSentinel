import { useState, type FormEvent, type KeyboardEvent } from "react"
import { ArrowUpIcon, BrainIcon, WrenchIcon } from "lucide-react"
import { Bubble, BubbleContent } from "@/components/ui/bubble"
import { CodeBlock, CodeBlockContent } from "@/components/ui/code-block"
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupTextarea,
} from "@/components/ui/input-group"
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
import { streamAgent } from "@/lib/api"
import { applyEvent, type Part } from "@/lib/stream"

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

export function AgentChat() {
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [text, setText] = useState("")
  const [streaming, setStreaming] = useState(false)
  // AgentCore needs a session id of at least 33 characters; a UUID has 36.
  const [sessionId] = useState(() => crypto.randomUUID())

  async function send(message: string) {
    const trimmed = message.trim()
    if (!trimmed || streaming) return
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
      await streamAgent(trimmed, sessionId, (ev) => update((parts) => applyEvent(parts, ev)))
    } catch (e) {
      const reason = e instanceof Error ? e.message : String(e)
      update((parts) => applyEvent(parts, { type: "text", text: `\n\nError: ${reason}` }))
    } finally {
      setStreaming(false)
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault()
    send(text)
  }

  function onKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault()
      e.currentTarget.form?.requestSubmit()
    }
  }

  return (
    <section className="flex min-h-0 flex-1 flex-col gap-3 rounded-xl border bg-card p-3">
      <MessageScrollerProvider autoScroll>
        <MessageScroller className="relative min-h-0 flex-1">
          <MessageScrollerViewport>
            <MessageScrollerContent className="p-2">
              {messages.length === 0 && (
                <div className="m-auto flex max-w-sm flex-col items-center gap-3 py-10 text-center">
                  <p className="text-sm text-muted-foreground">
                    Ask Guardian about your account. It can only read and propose fixes; you approve them.
                  </p>
                  <div className="flex flex-wrap justify-center gap-2">
                    {SUGGESTIONS.map((s) => (
                      <button
                        key={s}
                        type="button"
                        onClick={() => send(s)}
                        className="rounded-full border px-3 py-1 text-xs hover:bg-muted"
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                </div>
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
                        {msg.parts.length === 0 && (
                          <TraceLine status="running">
                            <TraceTitle>Guardian is working</TraceTitle>
                          </TraceLine>
                        )}
                        {msg.parts.map((p, i) =>
                          p.type === "tool" ? (
                            <ToolTrace key={p.id} part={p} />
                          ) : p.type === "reasoning" ? (
                            <ReasoningTrace key={i} part={p} />
                          ) : (
                            // shortcut: plain text, no Markdown; add Streamdown when the agent sends Markdown.
                            <p key={i} className="text-sm leading-relaxed whitespace-pre-wrap">
                              {p.text}
                            </p>
                          )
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

      <form onSubmit={onSubmit}>
        <InputGroup>
          <InputGroupTextarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Ask Guardian about your account..."
            aria-label="Message"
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
