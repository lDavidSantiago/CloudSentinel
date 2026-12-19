// Empty URL = use the fake data in fixtures.ts, so the UI works before the backend exists.
// The secret is sent in the x-guardian-secret header that every Guardian Lambda checks.
// It ships inside the JS bundle: do not publish the built site on a public URL.
export const CONFIG = {
  agentUrl: import.meta.env.VITE_AGENT_URL ?? "",
  findingsUrl: import.meta.env.VITE_FINDINGS_URL ?? "",
  secret: import.meta.env.VITE_SECRET_KEY ?? "",
  secretHeader: "x-guardian-secret",
}
