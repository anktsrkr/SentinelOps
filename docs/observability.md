# SentinelOps Observability Reference

Observability stack for `sentinelops-checkout` (`https://sentinelops-checkout.flyasp.net`) exported to Grafana Cloud (`https://savvypig3149.grafana.net`).

## OpenTelemetry Pipeline

`src/SentinelOps.ServiceDefaults/ServiceDefaultsExtensions.cs` configures tracing, metrics, and logging via `AddSentinelOpsDefaults`:

- **Resource attribute**: `service.name = "sentinelops-checkout"` (indexed as `service_name="sentinelops-checkout"` in Mimir/Loki and `resource.service.name="sentinelops-checkout"` in Tempo).
- **Protocol**: `http/protobuf` (`OtlpExportProtocol.HttpProtobuf`).
- **Signal endpoints**: appends `/v1/traces`, `/v1/metrics`, and `/v1/logs` to the configured OTLP base URL.
- **Configuration keys**:
  - `GRAFANA_OTLP_ENDPOINT` (fallback: `OTEL_EXPORTER_OTLP_ENDPOINT`)
  - `GRAFANA_OTLP_AUTH_HEADER` (fallback: `OTEL_EXPORTER_OTLP_HEADERS`) — accepts full `key=value`, `Basic <token>`, `Bearer <token>`, or raw base64 Basic credentials.
- **Checkout instrumentation**:
  - `Meter("SentinelOps.Checkout")` passed via `additionalMeters: ["SentinelOps.Checkout"]`
  - `ActivitySource("SentinelOps.Checkout")` passed via `additionalActivitySources: ["SentinelOps.Checkout"]`
- **Built-in instrumentation**: ASP.NET Core, `HttpClient`, and .NET Runtime metrics.
- **Health isolation**: `GET /health` always stays lightweight (no DB call) so probes return `200` even during injected checkout faults.

## Custom Metrics (`SentinelOps.Checkout`)

| Metric Name | Type | Unit | Tags | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `checkout_requests_total` | Counter | `{request}` | `release_version`, `fault_mode`, `status_code`, `outcome` | Request volume split by release, fault mode, HTTP status, and outcome |
| `checkout_errors_total` | Counter | `{error}` | `release_version`, `fault_mode`, `exception_type` | Unhandled/domain exceptions (`DivideByZeroException`, `NullReferenceException`, etc.) |
| `checkout_duration_ms` | Histogram | `ms` | `release_version`, `fault_mode`, `status_code` | End-to-end checkout request latency distribution |
| `checkout_pool_wait_count` | Counter | `{wait}` | `release_version`, `fault_mode` | Connection pool wait/contention events |

> **Mimir naming note:** Grafana Cloud Mimir normalizes OpenTelemetry monotonic counters with a `_total` suffix and Prometheus unit suffixes where applicable. Because `checkout_requests_total`, `checkout_errors_total`, and `checkout_pool_wait_count` are emitted with those names, verify in Explore whether your Mimir instance exposes `checkout_requests_total` directly or appends `_total` (avoid double-suffixing). Histograms export as `*_bucket`, `*_sum`, and `*_count` series (for `checkout_duration_ms`, check `checkout_duration_ms_bucket` or unit-suffixed `checkout_duration_milliseconds_bucket` if OTel unit translation is enabled).

## PromQL Queries (Mimir)

### 5xx Error Ratio

```promql
sum(rate(checkout_requests_total{service_name="sentinelops-checkout", status_code=~"5.."}[2m]))
/
clamp_min(sum(rate(checkout_requests_total{service_name="sentinelops-checkout"}[2m])), 0.001)
```

### p95 Checkout Latency (ms)

```promql
histogram_quantile(
  0.95,
  sum by (le, release_version, fault_mode) (
    rate(checkout_duration_ms_bucket{service_name="sentinelops-checkout"}[2m])
  )
)
```

### Exception Rate by Type

```promql
sum by (exception_type, release_version, fault_mode) (
  rate(checkout_errors_total{service_name="sentinelops-checkout"}[2m])
)
```

### DB Pool Wait Spike (events/sec)

```promql
sum by (release_version, fault_mode) (
  rate(checkout_pool_wait_count{service_name="sentinelops-checkout"}[2m])
)
```

## LogQL Queries (Loki)

All logs are scoped to `{service_name="sentinelops-checkout"}` and include formatted messages and scopes.

### `DivideByZeroException` (`bad-deploy` / `v2.3.8`)

```logql
{service_name="sentinelops-checkout"} |= "DivideByZeroException"
```

### `NullReferenceException` (`code-bug` / `enable_promo_v2`)

```logql
{service_name="sentinelops-checkout"} |= "NullReferenceException"
```

### Pool Wait Warnings (`pool-exhaustion`)

```logql
{service_name="sentinelops-checkout"} |~ "(?i)(pool wait|pool exhaustion|timeout waiting for connection)"
```

## TraceQL Queries (Tempo)

### Error Traces

```traceql
{ resource.service.name = "sentinelops-checkout" && status = error }
```

### Slow Checkout Spans (`pool-exhaustion`)

```traceql
{ resource.service.name = "sentinelops-checkout" && duration > 1s }
```

### Order-to-Trace Correlation

Successful checkout submissions persist the OpenTelemetry trace ID in `demo_orders.trace_id` (`src/SentinelOps.Storage/Migrations/001_initial_schema.sql`). Look up recent order trace IDs in Neon Postgres:

```sql
SELECT id, status, release_version, tax_exempt, promo_code, trace_id, created_at
FROM demo_orders
WHERE trace_id IS NOT NULL
ORDER BY created_at DESC
LIMIT 20;
```

Paste a returned `trace_id` directly into Grafana Tempo Trace ID search to inspect spans, tags, and linked Loki logs.

## Grafana Alerting & Webhook Contact Point

### Recommended Alert Rules

| Alert Name | Signal Query | Condition | Pending (`for`) | Scenario |
| :--- | :--- | :--- | :--- | :--- |
| `CheckoutHigh5xxRate` | 5xx Error Ratio | `> 0.05` (5%) | `1m` | `bad-deploy`, `code-bug` |
| `CheckoutHighP95Latency` | p95 Checkout Latency (ms) | `> 1500` ms | `1m` | `pool-exhaustion` |
| `CheckoutExceptionSpike` | Exception Rate by Type | `> 0.1` /s | `1m` | `bad-deploy`, `code-bug` |
| `CheckoutPoolWaitSpike` | DB Pool Wait Spike | `> 0.5` /s | `1m` | `pool-exhaustion` |

Include labels `service_name=sentinelops-checkout` and `severity=critical` (or `warning`) so Alertmanager payloads route cleanly into incident triage.

### Contact Point Configuration

`sentinelops-web` exposes `POST /webhooks/alertmanager` (`src/hosts/SentinelOps.Host.Web/Program.cs`):

- **Webhook URL**: `https://sentinelops-web.flyasp.net/webhooks/alertmanager`
- **HTTP Method**: `POST`
- **Required Header**: `X-SentinelOps-Webhook-Secret: <GRAFANA_WEBHOOK_SECRET>`
- **Verification**: constant-time SHA-256 comparison in `WebhookSignatureVerifier.VerifyConstantTime` (`src/SentinelOps.ServiceDefaults/WebhookSignatureVerifier.cs`).
- Returns `503` if `GRAFANA_WEBHOOK_SECRET` is unconfigured, `401` if the header is missing or invalid.

## Running Load & Fault-Injection Scripts

Never commit secrets or hardcode keys in scripts. Pass `CHECKOUT_OPS_KEY` via environment variable in the current shell session only.

### `k6/inject-scenario.ps1` (Windows PowerShell 5.1)

```powershell
# Set ops key in current session only (never commit or persist in git).
$env:CHECKOUT_OPS_KEY = "<your-ops-key>"

# Inject a fault and send 10 sample checkout requests.
.\k6\inject-scenario.ps1 -Scenario bad-deploy -TrafficCount 10
.\k6\inject-scenario.ps1 -Scenario code-bug -TrafficCount 10
.\k6\inject-scenario.ps1 -Scenario pool-exhaustion -TrafficCount 10

# Toggle fault only without sample traffic.
.\k6\inject-scenario.ps1 -Scenario bad-deploy -SkipTraffic

# Clear active fault and verify normal 2xx traffic.
.\k6\inject-scenario.ps1 -Scenario clear -TrafficCount 5
```

### `k6/checkout-load.js`

```powershell
# Steady baseline traffic (no ops key required).
k6 run -e SCENARIO=steady -e VUS=2 -e DURATION=60s .\k6\checkout-load.js

# Trigger bad-deploy mix (taxExempt=true / false).
k6 run -e SCENARIO=bad-deploy -e VUS=3 -e DURATION=90s .\k6\checkout-load.js

# Trigger code-bug mix (promoCode=LEGACY_NULL_META / SAVE10).
k6 run -e SCENARIO=code-bug -e VUS=3 -e DURATION=90s .\k6\checkout-load.js

# Pool exhaustion contention run.
k6 run -e SCENARIO=pool-exhaustion -e VUS=10 -e DURATION=90s .\k6\checkout-load.js

# Optional: let k6 setup() toggle the fault automatically (uses session env var).
$env:CHECKOUT_OPS_KEY = "<your-ops-key>"
k6 run -e SCENARIO=bad-deploy -e INJECT_FAULT=true -e CHECKOUT_OPS_KEY=$env:CHECKOUT_OPS_KEY .\k6\checkout-load.js
```

Note: `k6/checkout-load.js` reads `CHECKOUT_BASE_URL` (default `https://sentinelops-checkout.flyasp.net`), `CHECKOUT_OPS_KEY` (optional), `SCENARIO`, `VUS` (default `2`), and `DURATION` (default `60s`), and periodically hits `GET /health` to confirm health checks stay `200` during faults.
