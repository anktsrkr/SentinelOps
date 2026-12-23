---
name: blameless-postmortem
description: Produce a concise, evidence-backed blameless postmortem markdown summary after incident resolution.
compatibility: SentinelOps v1.0+
allowed-tools: query_prometheus query_loki query_tempo create_grafana_annotation
metadata:
  version: "1.0.0"
  category: Unknown
  risk_tier: "0"
---

# Blameless Postmortem Playbook

## Purpose
Generate a factual, redacted postmortem report attached to `VerificationResult.postmortemMarkdown`.

## Required Sections
1. **Summary**: one-paragraph impact statement with start/resolved timestamps and MTTR.
2. **Root Cause**: evidence-backed mechanism linking metrics, logs, traces, or commit SHA (never blame individuals).
3. **Mitigation**: exact action taken, risk tier, approval channel, and `payloadSha256` prefix.
4. **Falsification Checks**: hypotheses ruled out during diagnosis.
5. **Follow-Up Actions**: concrete preventive tasks (tests, alerts, runbook updates).

## Guardrails
- Never include raw tokens, passwords, connection strings, or PII in postmortem text.
- Cite only observed tool outputs; do not fabricate metrics or trace IDs.
