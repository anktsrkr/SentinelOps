---
name: feature-flag-canary-disable
description: Safely disable a regressing canary feature flag with full rollback metadata and blast radius assessment.
compatibility: SentinelOps v1.0+
allowed-tools: list_feature_flags query_prometheus query_loki set_feature_flag create_grafana_annotation
metadata:
  version: "1.0.0"
  category: ConfigResourceDegradation
  risk_tier: "2"
---

# Feature Flag Canary Disable Playbook

## Trigger Conditions
- Error rate or latency spike isolated to traffic carrying a newly enabled feature flag label.

## Diagnostic Steps (Tier 0)
1. Read current flag rollout state with `list_feature_flags`.
2. Compare error rates between flag-on and flag-off cohorts using `query_prometheus` and `query_loki`.

## Remediation Proposal (Tier 2 — Requires Human Approval)
1. Propose `set_feature_flag` setting `enabled=false` for the implicated key.
2. Set rollback action to `set_feature_flag` restoring the prior `enabled` and `rolloutPct` state.
3. Never disable unrelated flags in the same remediation plan.

## Verification
- Confirm cohort error delta collapses to zero during `slo-verification-soak` and annotate Grafana timeline.
