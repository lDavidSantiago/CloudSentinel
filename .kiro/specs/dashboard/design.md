# Design: dashboard

## Overview
```
frontend (React + Vite)
  ├─ FindingsPanel ──GET VITE_FINDINGS_URL──► findings Lambda (issue #2)   [fake data if empty]
  └─ AgentChat ─────POST VITE_AGENT_URL────► /api/agent ──Vite proxy──► local agent :8080/invocations
                                                           (deployed: proxy Lambda, not built yet)
```

## Stack
React 19, Vite, Tailwind v4, shadcn/ui (Base UI, `base-nova`), AI Elements (Message, Bubble, Message Scroller, Input Group, Trace, Code Block), `react-resizable-panels`, `next-themes`.

## Code
| File | Role |
|---|---|
| `src/config.ts` | `VITE_AGENT_URL`, `VITE_FINDINGS_URL`, `VITE_SECRET_KEY`, header name `x-guardian-secret`. |
| `src/lib/api.ts` | `getFindings()`, `getTools()`, `streamAgent()` (SSE or plain text). |
| `src/lib/stream.ts` | Event types, `applyEvent()` (events → message parts), `parseSse()`. Pure. |
| `src/lib/commands.ts` | `suggestTools()`, `parseCommand()`, `commandPrompt()`. Pure. |
| `src/lib/fixtures.ts` | Fake findings, fake tools, fake agent stream. |
| `src/components/findings-panel.tsx` | Score card and findings list. |
| `src/components/agent-chat.tsx` | Tool list, messages, traces, typing indicator, `/` menu and tool card. |
| `src/components/theme-toggle.tsx` | Light/dark button. |
| `src/App.tsx` | Header, resizable layout, panel toggle, demo badge. |
| `vite.config.ts` | `@` alias and the dev proxy `/api/agent` → `AGENT_DEV_URL` (default `http://localhost:8080`). |

The stream contract is in `.kiro/specs/investigator-agent/design.md`.

## Decisions
- **React instead of a single `index.html`**: AI Elements needs React; the build is still static files for Amplify.
- **Slash commands as prompts**: the frontend never calls tools itself. It asks the agent, which keeps its limits and picks the arguments.
- **Dev proxy**: the browser calls the same origin, so there is no CORS setup and no auth while testing locally.

## Open items
- Approve / Block / Undo buttons once the `fix` Lambda exists.
- The secret ends up in the JS bundle; move to Cognito/JWT after the MVP.

## Testing
`npm test` runs `node --test` on `src/lib/*.test.ts` (stream parser, event merging, slash commands). `npm run build` type-checks.
