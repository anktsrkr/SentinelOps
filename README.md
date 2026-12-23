# SentinelOps

Agent-driven SRE incident remediation platform (control-plane DAG over signed A2A specialist agents, Streamable HTTP MCP servers, fail-closed `AgentHooks`, and versioned `SKILL.md` runbooks).

## Deployment Topology (4 MonsterASP.NET Free Hosts)

| Host | URL | Responsibility |
| :--- | :--- | :--- |
| `sentinelops-web` | `https://sentinelops-web.flyasp.net` | React SPA (`wwwroot`), REST API, Workflow Orchestrator, SSE/SignalR, Webhooks |
| `sentinelops-agents` | `https://sentinelops-agents.flyasp.net` | 4 signed A2A specialist agents (`triage`, `diagnostics`, `remediation`, `verification`) |
| `sentinelops-mcp` | `https://sentinelops-mcp.tryasp.net` | 5 Streamable HTTP MCP tool servers (holds all external tool secrets) |
| `sentinelops-checkout` | `https://sentinelops-checkout.flyasp.net` | Isolated fault-injectable `CheckoutApi` demo target |

- **Database**: Neon Postgres 18 (`aws-eu-central-1`)
- **State / Dedupe / Locks**: Upstash Redis REST API (HTTPS 443)
- **Observability & Alerting**: Grafana Cloud (`https://savvypig3149.grafana.net`)
- **Auth**: Clerk (`SentinelOps`) + ES256 signed inter-service JWTs
- **Target Repo**: https://github.com/anktsrkr/sentinelops-checkout-demo
- **A2A SDK**: `extern/a2a-dotnet` submodule pinned at `de12512` (`1.0.0-preview5`)

## Cloning

```bash
git clone --recurse-submodules https://github.com/anktsrkr/SentinelOps.git
```

## Configuration

Copy `.env.example` to `.env.local` (gitignored) for local dev. Never commit secrets.
