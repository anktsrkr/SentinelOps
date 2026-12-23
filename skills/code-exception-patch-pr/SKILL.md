---
name: code-exception-patch-pr
description: Isolate recurring application exceptions from logs/traces and open a minimal Tier 1 pull request with a regression test.
compatibility: SentinelOps v1.0+
allowed-tools: query_loki query_tempo read_repo_file search_repo_code open_fix_pr comment_on_pr
metadata:
  version: "1.0.0"
  category: CodeException
  risk_tier: "1"
---

# Code Exception Patch PR Playbook

## Trigger Conditions
- Repeated unhandled exception (e.g. `NullReferenceException`, `DivideByZeroException`) tied to a specific source file and line.

## Diagnostic Steps (Tier 0)
1. Query `query_loki` for stack traces and group by normalized exception frame.
2. Fetch correlated span via `query_tempo` using `traceCorrelationId`.
3. Read affected source file via `read_repo_file` and locate the minimal guard or fix site.

## Remediation (Tier 1 Reversible)
1. Prepare a narrow patch plus one targeted xUnit regression test.
2. Call `open_fix_pr` targeting the demo repository on a dedicated `fix/<slug>` branch (never push directly to `main`).
3. Post evidence links and falsification checks via `comment_on_pr`.

## Escalation
- If the patch touches auth, schema migrations, or secret handling, stop and escalate for human review.
