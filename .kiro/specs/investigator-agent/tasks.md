# Tasks: investigator-agent

- [x] 1. Agent stack in `infra/agent.yaml`: tools Lambda, Gateway (MCP, IAM), Memory, runtime role, runtime (zip) (Req 3, 7)
- [x] 2. `agent/deploy.py`: Linux ARM64 build, deploy, `INFRA_VALUES.md`, `env`, `dev`
- [x] 3. Chat entrypoint in `agent/main.py` with input validation and error text (Req 1.5, 1.6)
- [x] 4. Gateway tools in `lambdas/agent_tools/handler.py`
  - [x] 4.1 `list_findings`, `get_finding`, `get_stats` (read-only)
  - [x] 4.2 `run_server_check` (SSM, `Guardian-ReadOnlyChecks` only)
  - [x] 4.3 `check_cves` (packages over SSM, matched with OSV)
  - [x] 4.4 `propose_fix` (pending row only) (Req 3.1)
- [x] 5. `deep_investigate` with Sonnet and read-only tools (Req 3.3)
- [x] 6. Cost limits: step limit, `maxTokens`, daily budget, token logs (Req 5)
- [x] 7. Memory hook: short-term turns, long-term facts, save user text + final answer only (Req 4.3, 6)
- [x] 8. UI stream events in `agent/guardian/stream.py` (Req 1.2–1.4)
- [x] 9. `list_tools` action without the model (Req 2)
- [x] 10. Readable logs (emoji, color in a terminal)
- [x] 11. Tests in `tests/test_agent.py` and `tests/test_agent_tools.py`
- [ ] 12. Proxy Lambda with the secret header for the deployed dashboard (Req 7.2)
- [ ] 13. Gateway target for the scanner Lambda (`scan_account`)
- [ ] 14. Filter attacker text out of the answer saved to long-term memory
