---
name: slo-verification-soak
description: Verify post-remediation SLO recovery over a bounded soak window and emit structured verification results.
compatibility: SentinelOps v1.0+
allowed-tools: query_prometheus query_loki get_service_health create_grafana_annotation
metadata:
  version: "1.0.0"
  category: Unknown
  risk_tier: "0"
---

# SLO Verification Soak Playbook

## Purpose
Confirm a completed Tier 1 or Tier 2 remediation restored target service SLOs without introducing secondary regressions.

## Steps (Tier 0 / Tier 1 Annotation)
1. Poll `get_service_health` and `query_prometheus` across the configured soak window (default 45 seconds).
2. Verify HTTP 5xx error rate stays below `maxErrorRatePct` and p95 latency stays below `maxP95LatencyMs`.
3. Scan `query_loki` for new fatal exception classes introduced after the remediation timestamp.
4. Emit `VerificationResult` with exact observed `errorRatePct`, `p95LatencyMs`, and `sloRecovered`.
5. If recovery passes, record a Grafana annotation via `create_grafana_annotation`.
6. If recovery fails, mark `sloRecovered=false` and trigger escalation or paired rollback review.
