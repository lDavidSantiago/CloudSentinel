// Empty URL = use the fake data in fixtures.ts, so the UI works before the backend exists.
// shortcut: the secret ships inside the JS bundle, so anyone can read it; move to Cognito/JWT after the MVP.
export const CONFIG = {
  agentUrl: import.meta.env.VITE_AGENT_URL ?? "",
  findingsUrl: import.meta.env.VITE_FINDINGS_URL ?? "",
  fixUrl: import.meta.env.VITE_FIX_URL ?? "",
  secret: import.meta.env.VITE_SECRET_KEY ?? "",
  secretHeader: "x-guardian-secret", // must match lambdas/shared/guardian_shared/http.py
}
