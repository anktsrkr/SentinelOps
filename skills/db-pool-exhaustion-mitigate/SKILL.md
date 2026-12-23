---
name: db-pool-exhaustion-mitigate
description: Diagnose Postgres connection pool saturation and propose safe contention mitigation via feature flag or pool recycle.
compatibility: SentinelOps v1.0+
allowed-tools: query_prometheus query_loki query_tempo list_feature_flags get_service_health set_feature_flag restart_service_pool
metadata:
  version: "1.0.0"
  category: ConfigResourceDegradation
  risk_tier: "2"
---

# DB Pool Exhaustion Mitigation Playbook

## Trigger Conditions
- Npgsql pool wait queue spike, connection acquisition timeouts, or sustained p95 checkout latency degradation.

## Diagnostic Steps (Tier 0)
1. Confirm pool wait depth and timeout errors via `query_prometheus` and `query_loki`.
2. Inspect slow spans via `query_tempo` to identify whether a background sync or retry loop holds connections open.
3. Call `list_feature_flags` to check whether a high-concurrency flag correlates with the saturation window.

## Remediation Proposal (Tier 2 — Requires Human Approval)
1. Prefer disabling the offending flag via `set_feature_flag` (`enabled=false`) before recycling workers.
2. Only propose `restart_service_pool` if active connections remain pinned after flag mitigation.
3. Attach paired rollback arguments and canonical `payloadSha256` digest to the approval request.

## Verification
- Confirm pool utilization drops below 50% and p95 latency recovers during the SLO soak window.
