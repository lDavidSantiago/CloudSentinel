import ReactMarkdown, { type Components } from "react-markdown"
import remarkGfm from "remark-gfm"
import { cn } from "@/lib/utils"

// react-markdown never renders raw HTML and strips javascript: links, so agent text
// (which can quote attacker data) stays plain text.
const components: Components = {
  p: ({ node: _, ...props }) => <p className="leading-relaxed" {...props} />,
  ul: ({ node: _, ...props }) => <ul className="list-disc space-y-1 pl-5" {...props} />,
  ol: ({ node: _, ...props }) => <ol className="list-decimal space-y-1 pl-5" {...props} />,
  h1: ({ node: _, ...props }) => <h3 className="text-base font-semibold" {...props} />,
  h2: ({ node: _, ...props }) => <h3 className="text-base font-semibold" {...props} />,
  h3: ({ node: _, ...props }) => <h4 className="font-semibold" {...props} />,
  strong: ({ node: _, ...props }) => <strong className="font-semibold text-foreground" {...props} />,
  a: ({ node: _, ...props }) => (
    <a className="text-primary underline underline-offset-2" target="_blank" rel="noopener noreferrer" {...props} />
  ),
  blockquote: ({ node: _, ...props }) => (
    <blockquote className="border-l-2 pl-3 text-muted-foreground" {...props} />
  ),
  code: ({ node: _, className, ...props }) => (
    <code className={cn("rounded bg-muted px-1 py-0.5 font-mono text-[0.85em]", className)} {...props} />
  ),
  pre: ({ node: _, ...props }) => (
    <pre className="overflow-x-auto rounded-lg border bg-muted/50 p-3 text-xs [&_code]:bg-transparent [&_code]:p-0" {...props} />
  ),
  table: ({ node: _, ...props }) => (
    <div className="overflow-x-auto rounded-lg border">
      <table className="w-full text-left text-sm" {...props} />
    </div>
  ),
  th: ({ node: _, ...props }) => <th className="border-b bg-muted/50 px-3 py-2 font-medium" {...props} />,
  td: ({ node: _, ...props }) => <td className="border-b px-3 py-2 align-top last:border-b-0" {...props} />,
  hr: () => <hr className="border-border" />,
}

export function Markdown({ children, streaming }: { children: string; streaming?: boolean }) {
  return (
    <div
      className={cn(
        "flex min-w-0 flex-col gap-3 text-sm wrap-break-word",
        // blinking cursor after the last block while the reply streams
        streaming && "[&>:last-child]:after:ml-0.5 [&>:last-child]:after:animate-pulse [&>:last-child]:after:content-['▍']"
      )}
    >
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={components}>
        {children}
      </ReactMarkdown>
    </div>
  )
}
