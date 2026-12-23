---
name: deploy-regression-rollback
description: Diagnose post-deploy 5xx or latency regressions and propose a safe Tier 2 rollback to the prior known-good release.
compatibility: SentinelOps v1.0+
allowed-tools: query_prometheus query_loki query_tempo list_recent_deploys get_commit_diff rollback_release create_grafana_annotation
metadata:
  version: "1.0.0"
  category: DeployRegression
  risk_tier: "2"
---

# Deploy Regression Rollback Playbook

## Trigger Conditions
- Alert indicates HTTP 5xx error ratio above SLO threshold or p95 latency regression within 30 minutes of a deployment.

## Diagnostic Steps (Tier 0)
1. Call `list_recent_deploys` to identify the active release and the previous known-good tag.
2. Query `query_prometheus` to confirm error ratio delta before vs. after deployment timestamp.
3. Query `query_loki` for dominant exception signatures scoped to the failing release.
4. Fetch `get_commit_diff` between previous known-good tag and suspect release to isolate the offending change.

## Falsification Checks
- Confirm Neon Postgres connection latency and Upstash Redis hit ratio did not independently degrade.
- Confirm inbound traffic RPS stayed within normal variance.

## Remediation Proposal (Tier 2 — Requires Human Approval)
1. Propose `rollback_release` targeting the previous known-good release version.
2. Pair rollback metadata with `deploy_release` as the inverse rollback action.
3. Do NOT execute directly; emit approval request with canonical `payloadSha256` digest.

## Verification
- Hand off to `slo-verification-soak` for a 45-second soak window and record a Grafana annotation via `create_grafana_annotation`.
