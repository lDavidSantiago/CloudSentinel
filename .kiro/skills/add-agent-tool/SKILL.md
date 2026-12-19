---
name: add-agent-tool
description: How to add a tool to Guardian's investigator agent (Bedrock tool use). Use it when the agent needs to see a new kind of information.
---

# Add a tool to the agent

1. **Read-only.** If the tool would change anything in AWS, it is not a tool: it must be a proposal via `propose_fix`.
2. **Write the function** in `lambdas/investigate/tools/<name>.py`. If the tool is one of our Lambdas, the function only invokes it with `lambda:InvokeFunction` and trims the result (see "Agent tools" in `tech.md`):
   - Takes simple arguments (str, int) and returns a small `dict`: top 5–10 items, text truncated to ~300 characters.
   - On any error, return `{"error": "<message>"}` instead of raising an exception.
   - If it returns honeypot data, mark it as `"untrusted": true`.
3. **Define the toolSpec** in `lambdas/investigate/tools/__init__.py`:
   - `name` in snake_case, `description` in English and concrete (the model picks tools by their description).
   - Strict JSON Schema `inputSchema`; use `enum` whenever there are fixed values.
4. **Register it** in `TOOLS` and in `TOOL_FUNCS`.
5. **Permissions:** add only the needed read action to `iam/investigate-policy.json`, with the most specific resource possible. For a Lambda tool, that is `lambda:InvokeFunction` on that Lambda's ARN only. Never on `fix`.
6. **Test** in `tests/test_investigate.py`: normal output, truncated output, and error returned as data.
7. Keep the total number of tools at 8 or fewer.
