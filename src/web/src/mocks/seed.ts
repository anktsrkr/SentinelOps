import type {
  AgentCardStatus,
  DashboardSummary,
  IncidentDagEdge,
  IncidentDagNode,
  IncidentRecord,
  PolicyAuditEntry,
} from '../types/contracts';
import { env } from '../lib/env';

function minutesAgo(mins: number): string {
  return new Date(Date.now() - mins * 60_000).toISOString();
}

function buildResolvedDag(opts: {
  alertLabel: string;
  diagSub: string;
  skillName: string;
  mcpTool: string;
  tier: 0 | 1 | 2;
  approvalLabel?: string;
  verifyMeta: string;
}): { nodes: IncidentDagNode[]; edges: IncidentDagEdge[] } {
  const nodes: IncidentDagNode[] = [
    {
      id: 'alert',
      kind: 'alert',
      label: opts.alertLabel,
      subtitle: 'Grafana Alertmanager',
      state: 'completed',
      meta: 'WEBHOOK 200',
    },
    {
      id: 'triage',
      kind: 'a2a',
      label: 'a2a-triage',
      subtitle: 'Dedup + Classification',
      state: 'completed',
      meta: 'ES256 VERIFIED',
      latencyMs: 640,
      tier: 0,
    },
    {
      id: 'diag',
      kind: 'a2a',
      label: 'a2a-diagnostics',
      subtitle: opts.diagSub,
      state: 'completed',
      meta: 'PROM / LOKI / TEMPO',
      latencyMs: 2180,
      tier: 0,
    },
    {
      id: 'remed',
      kind: 'a2a',
      label: 'a2a-remediation',
      subtitle: 'Plan + Blast Radius',
      state: 'completed',
      meta: 'SKILL LOADED',
      latencyMs: 1420,
      tier: opts.tier,
    },
    {
      id: 'skill',
      kind: 'skill',
      label: opts.skillName,
      subtitle: 'AgentSkill v1.2',
      state: 'completed',
      meta: 'SIGNED SPEC',
    },
    {
      id: 'gate',
      kind: 'approval',
      label: opts.approvalLabel ?? (opts.tier === 2 ? 'RequestPort Gate' : 'Policy Auto-Gate'),
      subtitle: opts.tier === 2 ? 'SHA-256 Digest Verified' : 'Tier 1 Reversible Allow',
      state: 'completed',
      meta: opts.tier === 2 ? 'ACK DASHBOARD' : 'AUTO-ALLOW',
      tier: opts.tier,
    },
    {
      id: 'mcp',
      kind: 'mcp',
      label: opts.mcpTool,
      subtitle: 'mcp-runtime-ops',
      state: 'completed',
      meta: 'IDEMPOTENT OK',
      latencyMs: 1890,
      tier: opts.tier,
    },
    {
      id: 'verify',
      kind: 'verify',
      label: 'a2a-verification',
      subtitle: 'SLO Soak 45s',
      state: 'completed',
      meta: opts.verifyMeta,
      latencyMs: 45120,
      tier: 0,
    },
  ];

  const edges: IncidentDagEdge[] = [
    { id: 'e-a-t', source: 'alert', target: 'triage', label: 'ingest', completed: true },
    { id: 'e-t-d', source: 'triage', target: 'diag', label: 'A2A JSONRPC', completed: true },
    { id: 'e-d-r', source: 'diag', target: 'remed', label: 'RCA report', completed: true },
    { id: 'e-s-r', source: 'skill', target: 'remed', label: 'skill', completed: true },
    { id: 'e-r-g', source: 'remed', target: 'gate', label: 'hook check', completed: true },
    { id: 'e-g-m', source: 'gate', target: 'mcp', label: 'approved', completed: true },
    { id: 'e-m-v', source: 'mcp', target: 'verify', label: 'soak', completed: true },
  ];

  return { nodes, edges };
}

export function createSeedAgents(): AgentCardStatus[] {
  return [
    {
      agentId: 'a2a-triage',
      displayName: 'Triage Classifier',
      endpointUrl: `${env.agentsUrl}/a2a/triage`,
      signatureAlg: 'ES256',
      keyId: 'so-ec256-2026-q4-01',
      verified: true,
      extensions: [
        'urn:sentinelops:ext:incident-dedupe:v1',
        'urn:sentinelops:ext:trace-correlation:v1',
      ],
      taskCount: 148,
      lastTaskState: 'completed',
      jwksUrl: `${env.agentsUrl}/.well-known/jwks.json`,
      lastSignedAt: minutesAgo(12),
      sampleProtoJson: JSON.stringify(
        {
          jsonrpc: '2.0',
          id: 'task-tr-9041',
          method: 'message/send',
          params: {
            message: {
              role: 'ROLE_USER',
              parts: [
                {
                  kind: 'data',
                  data: {
                    alertFingerprint: 'fp-9c12ab44e1',
                    serviceName: 'sentinelops-checkout',
                    severity: 'critical',
                    traceCorrelationId: '4bf92f3577b34da6a3ce929d0e0e4736',
                  },
                },
              ],
            },
            configuration: {
              acceptedOutputModes: ['application/json'],
              blocking: true,
            },
          },
        },
        null,
        2,
      ),
    },
    {
      agentId: 'a2a-diagnostics',
      displayName: 'Root-Cause Diagnostics',
      endpointUrl: `${env.agentsUrl}/a2a/diagnostics`,
      signatureAlg: 'ES256',
      keyId: 'so-ec256-2026-q4-01',
      verified: true,
      extensions: [
        'urn:sentinelops:ext:evidence-chain:v1',
        'urn:sentinelops:ext:falsification-checks:v1',
      ],
      taskCount: 112,
      lastTaskState: 'completed',
      jwksUrl: `${env.agentsUrl}/.well-known/jwks.json`,
      lastSignedAt: minutesAgo(11),
      sampleProtoJson: JSON.stringify(
        {
          jsonrpc: '2.0',
          id: 'task-dg-9042',
          result: {
            id: 'ctx-inc-2041',
            status: { state: 'TASK_STATE_COMPLETED' },
            artifacts: [
              {
                name: 'root_cause_report',
                parts: [
                  {
                    kind: 'data',
                    data: {
                      category: 'DeployRegression',
                      confidence: 0.94,
                      suspectCommitSha: 'c48b2f19d0a1',
                      falsificationChecks: [
                        'No DB lock contention delta in pg_stat_activity',
                        'Traffic RPS steady within 4% of 1h baseline',
                      ],
                    },
                  },
                ],
              },
            ],
          },
        },
        null,
        2,
      ),
    },
    {
      agentId: 'a2a-remediation',
      displayName: 'Remediation Planner',
      endpointUrl: `${env.agentsUrl}/a2a/remediation`,
      signatureAlg: 'ES256',
      keyId: 'so-ec256-2026-q4-02',
      verified: true,
      extensions: [
        'urn:sentinelops:ext:risk-tier-hook:v1',
        'urn:sentinelops:ext:payload-sha256:v1',
        'urn:sentinelops:ext:agent-skills:v1',
      ],
      taskCount: 89,
      lastTaskState: 'input-required',
      jwksUrl: `${env.agentsUrl}/.well-known/jwks.json`,
      lastSignedAt: minutesAgo(9),
      sampleProtoJson: JSON.stringify(
        {
          jsonrpc: '2.0',
          id: 'task-rm-9043',
          result: {
            id: 'ctx-inc-2041',
            status: {
              state: 'TASK_STATE_INPUT_REQUIRED',
              message: {
                parts: [
                  {
                    kind: 'data',
                    data: {
                      skillName: 'deploy-regression-rollback',
                      tier: 2,
                      payloadSha256:
                        '7f3c91a84b2de6f0139ab482c10de847f95a2b3c4d5e6f708192a3b4c5d6e7f8',
                      expiresInSeconds: 600,
                    },
                  },
                ],
              },
            },
          },
        },
        null,
        2,
      ),
    },
    {
      agentId: 'a2a-verification',
      displayName: 'SLO Verification & Postmortem',
      endpointUrl: `${env.agentsUrl}/a2a/verification`,
      signatureAlg: 'ES256',
      keyId: 'so-ec256-2026-q4-02',
      verified: true,
      extensions: [
        'urn:sentinelops:ext:slo-soak:v1',
        'urn:sentinelops:ext:grafana-annotation:v1',
      ],
      taskCount: 87,
      lastTaskState: 'completed',
      jwksUrl: `${env.agentsUrl}/.well-known/jwks.json`,
      lastSignedAt: minutesAgo(6),
      sampleProtoJson: JSON.stringify(
        {
          jsonrpc: '2.0',
          id: 'task-vf-9044',
          result: {
            id: 'ctx-inc-2041',
            status: { state: 'TASK_STATE_COMPLETED' },
            artifacts: [
              {
                name: 'verification_result',
                parts: [
                  {
                    kind: 'data',
                    data: {
                      sloRecovered: true,
                      errorRatePct: 0.18,
                      p95LatencyMs: 142,
                      soakWindowSeconds: 45,
                    },
                  },
                ],
              },
            ],
          },
        },
        null,
        2,
      ),
    },
  ];
}

export function createSeedIncidents(): IncidentRecord[] {
  const d1 = buildResolvedDag({
    alertLabel: 'Checkout5xxSpike',
    diagSub: 'Commit v2.3.8 diff',
    skillName: 'deploy-regression-rollback',
    mcpTool: 'rollback_release',
    tier: 2,
    verifyMeta: '0.18% ERR / 142ms',
  });
  const d2 = buildResolvedDag({
    alertLabel: 'PromoNullRef',
    diagSub: 'Loki + Git AST',
    skillName: 'csharp-null-guard-pr',
    mcpTool: 'open_fix_pr',
    tier: 1,
    verifyMeta: 'PR #42 GREEN',
  });
  const d3 = buildResolvedDag({
    alertLabel: 'PoolExhausted',
    diagSub: 'Npgsql pool wait',
    skillName: 'db-pool-exhaustion-mitigate',
    mcpTool: 'set_feature_flag',
    tier: 2,
    verifyMeta: 'POOL 14/60 USED',
  });
  const d4 = buildResolvedDag({
    alertLabel: 'RedisLatencyP99',
    diagSub: 'Upstash REST probe',
    skillName: 'cache-ttl-rebalance',
    mcpTool: 'patch_cache_policy',
    tier: 1,
    verifyMeta: 'P99 18ms OK',
  });
  const d5 = buildResolvedDag({
    alertLabel: 'RetryStormPayment',
    diagSub: 'Tempo span fanout',
    skillName: 'circuit-breaker-tighten',
    mcpTool: 'update_retry_budget',
    tier: 1,
    verifyMeta: 'FANOUT 1.1x',
  });
  const d6 = buildResolvedDag({
    alertLabel: 'CheckoutOomWarn',
    diagSub: 'Heap alloc spike',
    skillName: 'deploy-regression-rollback',
    mcpTool: 'rollback_release',
    tier: 2,
    verifyMeta: 'MEM 168/256 MB',
  });

  return [
    {
      id: 'INC-2041',
      title: 'Checkout 5xx regression after release v2.3.8',
      status: 'Resolved',
      category: 'DeployRegression',
      severity: 'critical',
      serviceName: 'sentinelops-checkout',
      startedAt: minutesAgo(38),
      resolvedAt: minutesAgo(35),
      mttrSeconds: 174,
      tokensUsed: 4820,
      tokenBudget: 12000,
      alert: {
        alertFingerprint: 'fp-9c12ab44e1',
        serviceName: 'sentinelops-checkout',
        severity: 'critical',
        summary: 'HTTP 5xx rate 6.84% (threshold 5.00%) for 2m on /api/checkout/submit',
        firedAt: minutesAgo(38),
        traceCorrelationId: '4bf92f3577b34da6a3ce929d0e0e4736',
        labels: { env: 'prod', release: 'v2.3.8', region: 'eu-w10' },
      },
      classification: {
        incidentId: 'INC-2041',
        category: 'DeployRegression',
        severity: 'critical',
        summary: 'Post-deploy 5xx spike isolated to payment tax rounding handler.',
        blastRadius: '18% of EU checkout submissions failing with HTTP 500.',
        dedupeRationale: 'No open incident with fingerprint fp-9c12ab44e1 in 30m window.',
      },
      rootCause: {
        incidentId: 'INC-2041',
        category: 'DeployRegression',
        confidence: 0.94,
        summary: 'Commit c48b2f19d0a1 introduced unguarded decimal division when taxExempt=true.',
        suspectCommitSha: 'c48b2f19d0a1',
        evidence: [
          {
            source: 'prometheus',
            query: 'sum(rate(http_server_requests_5xx[2m])) / sum(rate(http_server_requests_total[2m]))',
            summary: 'Error ratio rose 0.14% -> 6.84% starting 140s after deploy v2.3.8.',
            timestamp: minutesAgo(37),
            url: `${env.grafanaUrl}/explore`,
          },
          {
            source: 'loki',
            query: '{service_name="sentinelops-checkout"} |= "DivideByZeroException"',
            summary: '312 occurrences of DivideByZeroException in TaxCalculator.ComputeLine().',
            timestamp: minutesAgo(37),
          },
          {
            source: 'git',
            query: 'git diff v2.3.7..v2.3.8 -- src/Tax/TaxCalculator.cs',
            summary: 'Removed zero-check on taxableBase divisor in commit c48b2f19d0a1.',
            timestamp: minutesAgo(36),
            url: `${env.demoRepoUrl}/commits/main`,
          },
        ],
        falsificationChecks: [
          'Neon Postgres connection latency stayed flat at 11ms p95.',
          'Upstash Redis hit rate remained 96.4% with zero timeouts.',
        ],
      },
      plan: {
        incidentId: 'INC-2041',
        skillName: 'deploy-regression-rollback',
        skillVersion: '1.2.0',
        rationale: 'Clean revert to known-good release v2.3.7 restores SLO fastest with zero data migration.',
        actions: [
          {
            actionId: 'act-2041-1',
            mcpServer: 'mcp-runtime-ops',
            toolName: 'rollback_release',
            argumentsJson: JSON.stringify({ service: 'sentinelops-checkout', targetVersion: 'v2.3.7' }),
            tier: 2,
            rollbackToolName: 'deploy_release',
            rollbackArgumentsJson: JSON.stringify({ service: 'sentinelops-checkout', targetVersion: 'v2.3.8' }),
            blastRadiusSummary: 'Recycles single In-Process worker (~4s cold start). Zero schema change.',
            idempotencyKey: 'idem-inc2041-rb-v237',
            payloadSha256: '7f3c91a84b2de6f0139ab482c10de847f95a2b3c4d5e6f708192a3b4c5d6e7f8',
          },
        ],
      },
      approval: {
        id: 'apr-2041',
        incidentId: 'INC-2041',
        action: {
          actionId: 'act-2041-1',
          mcpServer: 'mcp-runtime-ops',
          toolName: 'rollback_release',
          argumentsJson: JSON.stringify({ service: 'sentinelops-checkout', targetVersion: 'v2.3.7' }),
          tier: 2,
          rollbackToolName: 'deploy_release',
          rollbackArgumentsJson: JSON.stringify({ service: 'sentinelops-checkout', targetVersion: 'v2.3.8' }),
          blastRadiusSummary: 'Recycles single In-Process worker (~4s cold start). Zero schema change.',
          idempotencyKey: 'idem-inc2041-rb-v237',
          payloadSha256: '7f3c91a84b2de6f0139ab482c10de847f95a2b3c4d5e6f708192a3b4c5d6e7f8',
        },
        payloadSha256: '7f3c91a84b2de6f0139ab482c10de847f95a2b3c4d5e6f708192a3b4c5d6e7f8',
        tier: 2,
        status: 'Approved',
        requestedAt: minutesAgo(36),
        expiresAt: minutesAgo(26),
        decidedBy: 'ops@sentinelops.dev',
        decisionChannel: 'dashboard',
        rationale: 'Digest verified; approve rollback to v2.3.7.',
      },
      verification: {
        incidentId: 'INC-2041',
        sloRecovered: true,
        errorRatePct: 0.18,
        p95LatencyMs: 142,
        summary: '45s soak green: 5xx dropped 6.84% -> 0.18%, p95 latency 142ms.',
        grafanaAnnotationUrl: `${env.grafanaUrl}/dashboards`,
        postmortemMarkdown: `### INC-2041 Postmortem\n- **Root Cause**: Unchecked zero divisor in \`TaxCalculator.ComputeLine\` (commit \`c48b2f19d0a1\`).\n- **Mitigation**: Rolled back \`sentinelops-checkout\` to \`v2.3.7\` after Tier 2 digest approval.\n- **MTTR**: 2m 54s. Zero data loss.\n- **Follow-up**: Add property-based xUnit test for \`taxExempt=true\`.`,
      },
      dagNodes: d1.nodes,
      dagEdges: d1.edges,
      timeline: [],
    },
    {
      id: 'INC-2038',
      title: 'Promo coupon NullReferenceException spike',
      status: 'Resolved',
      category: 'CodeException',
      severity: 'warning',
      serviceName: 'sentinelops-checkout',
      startedAt: minutesAgo(142),
      resolvedAt: minutesAgo(139),
      mttrSeconds: 138,
      tokensUsed: 5410,
      tokenBudget: 12000,
      prUrl: `${env.demoRepoUrl}/pulls`,
      alert: {
        alertFingerprint: 'fp-4b11f89c02',
        serviceName: 'sentinelops-checkout',
        severity: 'warning',
        summary: 'NullReferenceException rate 2.4% on PromoEvaluator.Apply',
        firedAt: minutesAgo(142),
        traceCorrelationId: '7ae20c11b3214fa09c8a45c20f9e11a8',
        labels: { env: 'prod', flag: 'enable_promo_v2' },
      },
      classification: {
        incidentId: 'INC-2038',
        category: 'CodeException',
        severity: 'warning',
        summary: 'Missing null guard on optional coupon expiry metadata.',
        blastRadius: 'Promo redemptions returning 500 on legacy codes.',
        dedupeRationale: 'Distinct stack hash from open alerts.',
      },
      rootCause: {
        incidentId: 'INC-2038',
        category: 'CodeException',
        confidence: 0.91,
        summary: 'PromoEvaluator dereferences coupon.Meta.ExpiresAt when Meta is null.',
        suspectFlagKey: 'enable_promo_v2',
        evidence: [
          {
            source: 'loki',
            query: '{service_name="sentinelops-checkout"} |= "PromoEvaluator.Apply"',
            summary: '148 stack traces hitting PromoEvaluator.cs:64.',
            timestamp: minutesAgo(141),
          },
          {
            source: 'tempo',
            query: 'traceId=7ae20c11b3214fa09c8a45c20f9e11a8',
            summary: 'Span checkout.promo.apply failed 18ms in.',
            timestamp: minutesAgo(141),
          },
        ],
        falsificationChecks: ['Flag off in staging produces zero exceptions.'],
      },
      verification: {
        incidentId: 'INC-2038',
        sloRecovered: true,
        errorRatePct: 0.09,
        p95LatencyMs: 118,
        summary: 'Tier 1 PR drafted with xUnit regression test; auto-approved by policy.',
        grafanaAnnotationUrl: `${env.grafanaUrl}/dashboards`,
      },
      dagNodes: d2.nodes,
      dagEdges: d2.edges,
      timeline: [],
    },
    {
      id: 'INC-2035',
      title: 'Neon Postgres connection pool saturation',
      status: 'Resolved',
      category: 'ConfigResourceDegradation',
      severity: 'critical',
      serviceName: 'sentinelops-checkout',
      startedAt: minutesAgo(310),
      resolvedAt: minutesAgo(306),
      mttrSeconds: 226,
      tokensUsed: 6180,
      tokenBudget: 12000,
      alert: {
        alertFingerprint: 'fp-19dd0c812e',
        serviceName: 'sentinelops-checkout',
        severity: 'critical',
        summary: 'Npgsql pool wait queue > 40 requests for 60s',
        firedAt: minutesAgo(310),
        traceCorrelationId: '9cd83e2a117640b1815a3f1e9c210b44',
        labels: { env: 'prod', db: 'neon-eu-w10' },
      },
      classification: {
        incidentId: 'INC-2035',
        category: 'ConfigResourceDegradation',
        severity: 'critical',
        summary: 'Unbounded cart sync holding pooled connections open during upstream retry.',
        blastRadius: 'Checkout latency p95 jumped 125ms -> 4.8s.',
        dedupeRationale: 'First pool saturation event in 24h.',
      },
      verification: {
        incidentId: 'INC-2035',
        sloRecovered: true,
        errorRatePct: 0.22,
        p95LatencyMs: 151,
        summary: 'Disabled enable_unbounded_cart_sync and cycled idle pool; usage 14/60.',
        grafanaAnnotationUrl: `${env.grafanaUrl}/dashboards`,
      },
      dagNodes: d3.nodes,
      dagEdges: d3.edges,
      timeline: [],
    },
    {
      id: 'INC-2029',
      title: 'Upstash cache miss storm on catalog SKUs',
      status: 'Resolved',
      category: 'ConfigResourceDegradation',
      severity: 'warning',
      serviceName: 'sentinelops-checkout',
      startedAt: minutesAgo(740),
      resolvedAt: minutesAgo(738),
      mttrSeconds: 112,
      tokensUsed: 3290,
      tokenBudget: 12000,
      alert: {
        alertFingerprint: 'fp-88ea29f01b',
        serviceName: 'sentinelops-checkout',
        severity: 'warning',
        summary: 'Cache hit ratio dropped 94% -> 41% on sku:price:*',
        firedAt: minutesAgo(740),
        traceCorrelationId: '2fa01d4b88764c23a1094e61d7b8c902',
        labels: { env: 'prod', cache: 'upstash' },
      },
      verification: {
        incidentId: 'INC-2029',
        sloRecovered: true,
        errorRatePct: 0.05,
        p95LatencyMs: 96,
        summary: 'Jittered TTL rebalance stabilized hit ratio at 95.1%.',
      },
      dagNodes: d4.nodes,
      dagEdges: d4.edges,
      timeline: [],
    },
    {
      id: 'INC-2024',
      title: 'Payment gateway retry fanout amplification',
      status: 'Resolved',
      category: 'ConfigResourceDegradation',
      severity: 'warning',
      serviceName: 'sentinelops-checkout',
      startedAt: minutesAgo(1280),
      resolvedAt: minutesAgo(1277),
      mttrSeconds: 164,
      tokensUsed: 4050,
      tokenBudget: 12000,
      alert: {
        alertFingerprint: 'fp-33bc712d9a',
        serviceName: 'sentinelops-checkout',
        severity: 'warning',
        summary: 'Outbound retry ratio reached 3.6x baseline',
        firedAt: minutesAgo(1280),
        traceCorrelationId: '5de821ab49f047129c013be7aa5512d9',
        labels: { env: 'prod', dep: 'psp-sandbox' },
      },
      verification: {
        incidentId: 'INC-2024',
        sloRecovered: true,
        errorRatePct: 0.11,
        p95LatencyMs: 134,
        summary: 'Retry budget capped at 1.2x; upstream recovered cleanly.',
      },
      dagNodes: d5.nodes,
      dagEdges: d5.edges,
      timeline: [],
    },
    {
      id: 'INC-2019',
      title: 'Worker memory ceiling breach (248 / 256 MB)',
      status: 'Resolved',
      category: 'DeployRegression',
      severity: 'critical',
      serviceName: 'sentinelops-checkout',
      startedAt: minutesAgo(1890),
      resolvedAt: minutesAgo(1886),
      mttrSeconds: 205,
      tokensUsed: 4990,
      tokenBudget: 12000,
      alert: {
        alertFingerprint: 'fp-55af90e44c',
        serviceName: 'sentinelops-checkout',
        severity: 'critical',
        summary: 'Private working set > 95% of 256 MB plan limit',
        firedAt: minutesAgo(1890),
        traceCorrelationId: '8bc11f3d22094511a7e8b24d109c441f',
        labels: { env: 'prod', release: 'v2.3.5' },
      },
      verification: {
        incidentId: 'INC-2019',
        sloRecovered: true,
        errorRatePct: 0.12,
        p95LatencyMs: 129,
        summary: 'Rolled back streaming buffer regression; memory settled at 168 MB.',
      },
      dagNodes: d6.nodes,
      dagEdges: d6.edges,
      timeline: [],
    },
  ];
}

export function createSeedAuditLog(): PolicyAuditEntry[] {
  return [
    {
      id: 'aud-901',
      incidentId: 'INC-2041',
      agentId: 'a2a-diagnostics',
      mcpServer: 'mcp-observability',
      toolName: 'query_prometheus',
      tier: 0,
      verdict: 'Allow',
      argsRedactedJson: '{"expr":"rate(http_server_requests_5xx[2m])"}',
      idempotencyKey: 'idem-2041-prom-01',
      latencyMs: 184,
      tokensUsed: 920,
      timestamp: minutesAgo(37),
    },
    {
      id: 'aud-902',
      incidentId: 'INC-2041',
      agentId: 'a2a-diagnostics',
      mcpServer: 'mcp-observability',
      toolName: 'query_loki',
      tier: 0,
      verdict: 'Allow',
      argsRedactedJson: '{"selector":"{service_name=\\"sentinelops-checkout\\"}","limit":50}',
      idempotencyKey: 'idem-2041-loki-01',
      latencyMs: 246,
      tokensUsed: 1180,
      timestamp: minutesAgo(37),
    },
    {
      id: 'aud-903',
      incidentId: 'INC-2041',
      agentId: 'a2a-remediation',
      mcpServer: 'mcp-runtime-ops',
      toolName: 'rollback_release',
      tier: 2,
      verdict: 'BlockForApproval',
      argsRedactedJson: '{"service":"sentinelops-checkout","targetVersion":"v2.3.7"}',
      idempotencyKey: 'idem-inc2041-rb-v237',
      latencyMs: 19,
      tokensUsed: 1410,
      timestamp: minutesAgo(36),
    },
    {
      id: 'aud-904',
      incidentId: 'INC-2041',
      agentId: 'a2a-remediation',
      mcpServer: 'mcp-runtime-ops',
      toolName: 'drop_database_schema',
      tier: 2,
      verdict: 'DenyUnknownTool',
      argsRedactedJson: '{"target":"[REDACTED]"}',
      idempotencyKey: 'idem-2041-deny-01',
      latencyMs: 4,
      tokensUsed: 0,
      timestamp: minutesAgo(36),
    },
    {
      id: 'aud-905',
      incidentId: 'INC-2038',
      agentId: 'a2a-remediation',
      mcpServer: 'mcp-github',
      toolName: 'open_fix_pr',
      tier: 1,
      verdict: 'Allow',
      argsRedactedJson: '{"repo":"anktsrkr/sentinelops-checkout-demo","branch":"fix/promo-null-guard","token":"[REDACTED]"}',
      idempotencyKey: 'idem-2038-pr-01',
      latencyMs: 612,
      tokensUsed: 1840,
      timestamp: minutesAgo(140),
    },
    {
      id: 'aud-906',
      incidentId: 'INC-2035',
      agentId: 'a2a-remediation',
      mcpServer: 'mcp-runtime-ops',
      toolName: 'set_feature_flag',
      tier: 2,
      verdict: 'BlockForApproval',
      argsRedactedJson: '{"flag":"enable_unbounded_cart_sync","enabled":false}',
      idempotencyKey: 'idem-2035-flag-01',
      latencyMs: 14,
      tokensUsed: 1290,
      timestamp: minutesAgo(308),
    },
    {
      id: 'aud-907',
      incidentId: 'INC-2029',
      agentId: 'a2a-diagnostics',
      mcpServer: 'mcp-observability',
      toolName: 'run_unbounded_log_scan',
      tier: 0,
      verdict: 'DenyBudget',
      argsRedactedJson: '{"range":"30d","limit":50000}',
      idempotencyKey: 'idem-2029-bgt-01',
      latencyMs: 6,
      tokensUsed: 0,
      timestamp: minutesAgo(739),
    },
    {
      id: 'aud-908',
      incidentId: 'INC-2024',
      agentId: 'a2a-remediation',
      mcpServer: 'mcp-runtime-ops',
      toolName: 'update_retry_budget',
      tier: 1,
      verdict: 'Allow',
      argsRedactedJson: '{"service":"sentinelops-checkout","maxRetryRatio":1.2}',
      idempotencyKey: 'idem-2024-rb-01',
      latencyMs: 318,
      tokensUsed: 1120,
      timestamp: minutesAgo(1278),
    },
  ];
}

export function computeSummary(incidents: IncidentRecord[], auditLog: PolicyAuditEntry[]): DashboardSummary {
  const activeStatuses = new Set([
    'AlertReceived',
    'Triaging',
    'Diagnosing',
    'Planning',
    'AwaitingApproval',
    'Executing',
    'Verifying',
    'RollingBack',
  ]);
  const activeIncidents = incidents.filter((i) => activeStatuses.has(i.status)).length;
  const resolved = incidents.filter((i) => i.status === 'Resolved' || i.status === 'Postmortem');
  const mttrs = resolved
    .map((i) => i.mttrSeconds)
    .filter((x): x is number => typeof x === 'number')
    .sort((a, b) => a - b);

  const medianMttrSeconds =
    mttrs.length === 0
      ? 0
      : mttrs.length % 2 === 1
        ? mttrs[(mttrs.length - 1) / 2]
        : Math.round((mttrs[mttrs.length / 2 - 1] + mttrs[mttrs.length / 2]) / 2);

  const autoContainedCount = incidents.filter(
    (i) => (i.status === 'Resolved' || i.status === 'Postmortem') && i.verification?.sloRecovered,
  ).length;
  const autoContainedPct =
    resolved.length === 0 ? 0 : Math.round((autoContainedCount / resolved.length) * 100);

  const tokensUsedTotal = incidents.reduce((sum, i) => sum + i.tokensUsed, 0);
  const hookDeniesCount = auditLog.filter(
    (a) => a.verdict === 'DenyUnknownTool' || a.verdict === 'DenyBudget',
  ).length;
  const pendingApprovals = incidents.filter((i) => i.approval?.status === 'Pending').length;

  return {
    activeIncidents,
    resolvedCount: resolved.length,
    medianMttrSeconds,
    autoContainedPct,
    tokensUsedTotal,
    hookDeniesCount,
    pendingApprovals,
  };
}
