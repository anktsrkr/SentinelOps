export type ApiMode = 'mock' | 'live';

const rawMode = (import.meta.env.VITE_API_MODE ?? 'mock').toString().toLowerCase();

export const env = {
  apiMode: (rawMode === 'live' ? 'live' : 'mock') as ApiMode,
  apiBaseUrl: (import.meta.env.VITE_API_BASE_URL ?? '').toString().replace(/\/+$/, ''),
  clerkPublishableKey: (import.meta.env.VITE_CLERK_PUBLISHABLE_KEY ?? '').toString().trim(),
  grafanaUrl: (import.meta.env.VITE_GRAFANA_URL ?? 'https://savvypig3149.grafana.net').toString(),
  checkoutUrl: (import.meta.env.VITE_CHECKOUT_URL ?? 'https://sentinelops-checkout.flyasp.net').toString(),
  agentsUrl: (import.meta.env.VITE_AGENTS_URL ?? 'https://sentinelops-agents.flyasp.net').toString(),
  mcpUrl: (import.meta.env.VITE_MCP_URL ?? 'https://sentinelops-mcp.tryasp.net').toString(),
  demoRepoUrl: (import.meta.env.VITE_DEMO_REPO_URL ?? 'https://github.com/anktsrkr/sentinelops-checkout-demo').toString(),
};
