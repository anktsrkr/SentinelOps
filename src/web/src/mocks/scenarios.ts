import type {
  ApprovalRequest,
  IncidentClassification,
  IncidentDagEdge,
  IncidentDagNode,
  IncidentRecord,
  PolicyAuditEntry,
  RemediationPlan,
  RootCauseReport,
  ScenarioId,
  VerificationResult,
} from '../types/contracts';
import { env } from '../lib/env';

export interface ScenarioMetadata {
  id: ScenarioId;
  label: string;
  shortLabel: string;
  tierLabel: string;
  summary: string;
  requiresApproval: boolean;
}

export const SCENARIO_CATALOG: ScenarioMetadata[] = [
  {
    id: 'bad-deploy',
    label: 'Bad Deploy (v2.4.0 5xx)',
    shortLabel: 'bad-deploy',
    tierLabel: 'T2 GATE',
    summary: '5xx spike > 5%, correlates v2.4.0 commit, pauses at RequestPort for rollback approval.',
    requiresApproval: true,
  },
  {
    id: 'code-bug',
    label: 'Code Bug (promo_v2 NRE)',
    shortLabel: 'code-bug',
    tierLabel: 'T1 AUTO',
    summary: 'NullReferenceException spike, drafts minimal fix + xUnit test PR auto-allowed by policy.',
    requiresApproval: false,
  },
  {
    id: 'pool-exhaustion',
    label: 'Pool Exhaustion (cart sync)',
    shortLabel: 'pool-exhaustion',
    tierLabel: 'T2 GATE',
    summary: 'DB pool saturated by unbounded cart sync; pauses to disable flag + cycle pool.',
    requiresApproval: true,
  },
];

export interface ScenarioStep {
  delayMs: number;
  mutate: (inc: IncidentRecord, nowIso: string) => void;
  eventType:
    | 'stage.started'
    | 'stage.completed'
    | 'a2a.message'
    | 'mcp.call'
    | 'approval.requested'
    | 'verification.soak'
    | 'incident.resolved'
    | 'policy.audit';
  stage: IncidentRecord['status'];
  payload: Record<string, unknown>;
  audit?: Omit<PolicyAuditEntry, 'id' | 'incidentId' | 'timestamp'>;
}

export interface ScenarioBlueprint {
  initialIncident: (incidentId: string, nowIso: string) => IncidentRecord;
  preApprovalSteps: ScenarioStep[];
  postApprovalSteps: ScenarioStep[];
}

function setNode(nodes: IncidentDagNode[], id: string, patch: Partial<IncidentDagNode>): void {
  const n = nodes.find((x) => x.id === id);
  if (n) Object.assign(n, patch);
}

function setEdge(edges: IncidentDagEdge[], id: string, patch: Partial<IncidentDagEdge>): void {
  const e = edges.find((x) => x.id === id);
  if (e) Object.assign(e, patch);
}

function makeBaseDag(alertLabel: string, skillLabel: string, mcpLabel: string, tier: 1 | 2): {
  nodes: IncidentDagNode[];
  edges: IncidentDagEdge[];
} {
  return {
    nodes: [
      {
        id: 'alert',
        kind: 'alert',
        label: alertLabel,
        subtitle: 'Grafana Alertmanager',
        state: 'active',
        meta: 'WEBHOOK 200',
      },
      {
        id: 'triage',
        kind: 'a2a',
        label: 'a2a-triage',
        subtitle: 'Dedup + Classification',
        state: 'idle',
        tier: 0,
      },
      {
        id: 'diag',
        kind: 'a2a',
        label: 'a2a-diagnostics',
        subtitle: 'Telemetry + Git RCA',
        state: 'idle',
        tier: 0,
      },
      {
        id: 'remed',
        kind: 'a2a',
        label: 'a2a-remediation',
        subtitle: 'Action Plan + Digest',
        state: 'idle',
        tier,
      },
      {
        id: 'skill',
        kind: 'skill',
        label: skillLabel,
        subtitle: 'AgentSkill v1.3',
        state: 'idle',
      },
      {
        id: 'gate',
        kind: 'approval',
        label: tier === 2 ? 'RequestPort Gate' : 'Policy Auto-Gate',
        subtitle: tier === 2 ? 'Awaiting Operator ACK' : 'Tier 1 Policy Check',
        state: 'idle',
        tier,
      },
      {
        id: 'mcp',
        kind: 'mcp',
        label: mcpLabel,
        subtitle: tier === 1 ? 'mcp-github' : 'mcp-runtime-ops',
        state: 'idle',
        tier,
      },
      {
        id: 'verify',
        kind: 'verify',
        label: 'a2a-verification',
        subtitle: 'SLO Soak 45s',
        state: 'idle',
        tier: 0,
      },
    ],
    edges: [
      { id: 'e-a-t', source: 'alert', target: 'triage', label: 'ingest', active: true },
      { id: 'e-t-d', source: 'triage', target: 'diag', label: 'A2A JSONRPC' },
      { id: 'e-d-r', source: 'diag', target: 'remed', label: 'RCA report' },
      { id: 'e-s-r', source: 'skill', target: 'remed', label: 'skill' },
      { id: 'e-r-g', source: 'remed', target: 'gate', label: 'hook check' },
      { id: 'e-g-m', source: 'gate', target: 'mcp', label: tier === 2 ? 'approved' : 'auto-allow' },
      { id: 'e-m-v', source: 'mcp', target: 'verify', label: 'soak' },
    ],
  };
}

export function buildScenarioBlueprint(scenarioId: ScenarioId): ScenarioBlueprint {
  if (scenarioId === 'bad-deploy') {
    const payloadSha =
      'a8f4d21e9b0c7634512fe89a0c3b7d14e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a';

    return {
      initialIncident: (id, nowIso) => {
        const dag = makeBaseDag('CheckoutHighErrorRate', 'deploy-regression-rollback', 'rollback_release', 2);
        return {
          id,
          title: 'CheckoutHighErrorRate: 5xx > 5% after v2.4.0',
          scenarioId,
          status: 'AlertReceived',
          category: 'Unknown',
          severity: 'critical',
          serviceName: 'sentinelops-checkout',
          startedAt: nowIso,
          tokensUsed: 0,
          tokenBudget: 12000,
          alert: {
            alertFingerprint: `fp-${id.toLowerCase()}-v240`,
            serviceName: 'sentinelops-checkout',
            severity: 'critical',
            summary: '5xx error rate 7.92% on /api/checkout/confirm (threshold 5.00%)',
            firedAt: nowIso,
            traceCorrelationId: 'e1f2a3b4c5d67890a1b2c3d4e5f60718',
            labels: { env: 'prod', release: 'v2.4.0', rule: 'CheckoutHighErrorRate' },
          },
          dagNodes: dag.nodes,
          dagEdges: dag.edges,
          timeline: [],
        };
      },
      preApprovalSteps: [
        {
          delayMs: 850,
          stage: 'Triaging',
          eventType: 'a2a.message',
          payload: { agent: 'a2a-triage', message: 'Alert ingested; running dedupe + classification.' },
          mutate: (inc) => {
            inc.status = 'Triaging';
            inc.tokensUsed += 620;
            setNode(inc.dagNodes, 'alert', { state: 'completed' });
            setNode(inc.dagNodes, 'triage', { state: 'active', meta: 'RUNNING' });
            setEdge(inc.dagEdges, 'e-a-t', { active: false, completed: true });
          },
        },
        {
          delayMs: 1100,
          stage: 'Diagnosing',
          eventType: 'stage.completed',
          payload: { agent: 'a2a-triage', category: 'DeployRegression' },
          audit: {
            agentId: 'a2a-triage',
            mcpServer: 'mcp-observability',
            toolName: 'query_prometheus',
            tier: 0,
            verdict: 'Allow',
            argsRedactedJson: '{"expr":"sum(rate(http_5xx_total[2m])) / sum(rate(http_total[2m]))"}',
            idempotencyKey: 'idem-bd-triage-01',
            latencyMs: 162,
            tokensUsed: 840,
          },
          mutate: (inc) => {
            const classification: IncidentClassification = {
              incidentId: inc.id,
              category: 'DeployRegression',
              severity: 'critical',
              summary: '5xx surge correlates tightly with release v2.4.0 rollout.',
              blastRadius: '22% of checkout confirmations failing with HTTP 502.',
              dedupeRationale: 'No matching fingerprint active in last 30m window.',
            };
            inc.classification = classification;
            inc.category = 'DeployRegression';
            inc.status = 'Diagnosing';
            inc.tokensUsed += 840;
            setNode(inc.dagNodes, 'triage', { state: 'completed', meta: 'ES256 VERIFIED', latencyMs: 690 });
            setNode(inc.dagNodes, 'diag', { state: 'active', meta: 'QUERYING OTEL' });
            setEdge(inc.dagEdges, 'e-t-d', { active: true });
          },
        },
        {
          delayMs: 1400,
          stage: 'Planning',
          eventType: 'mcp.call',
          payload: { tool: 'git_compare_releases', suspectCommitSha: 'f19d04a8c2e1' },
          audit: {
            agentId: 'a2a-diagnostics',
            mcpServer: 'mcp-observability',
            toolName: 'query_loki',
            tier: 0,
            verdict: 'Allow',
            argsRedactedJson: '{"selector":"{service_name=\\"sentinelops-checkout\\",level=\\"error\\"}","limit":40}',
            idempotencyKey: 'idem-bd-loki-01',
            latencyMs: 248,
            tokensUsed: 1520,
          },
          mutate: (inc, nowIso) => {
            const rca: RootCauseReport = {
              incidentId: inc.id,
              category: 'DeployRegression',
              confidence: 0.96,
              summary: 'Release v2.4.0 (commit f19d04a8c2e1) removed idempotency header check causing downstream HTTP 502.',
              suspectCommitSha: 'f19d04a8c2e1',
              evidence: [
                {
                  source: 'prometheus',
                  query: 'checkout_http_5xx_ratio{release="v2.4.0"}',
                  summary: 'Error ratio spiked 0.12% -> 7.92% 95s after v2.4.0 deploy.',
                  timestamp: nowIso,
                  url: `${env.grafanaUrl}/explore`,
                },
                {
                  source: 'loki',
                  query: '{service_name="sentinelops-checkout"} |= "missing X-Idempotency-Key"',
                  summary: '418 matching errors strictly from worker version v2.4.0.',
                  timestamp: nowIso,
                },
                {
                  source: 'git',
                  query: 'git diff v2.3.1..v2.4.0 -- src/Payments/GatewayClient.cs',
                  summary: 'Header injection skipped when retryAttempt == 0.',
                  timestamp: nowIso,
                  url: `${env.demoRepoUrl}/commits/main`,
                },
              ],
              falsificationChecks: [
                'Neon Postgres CPU and locks nominal (8% CPU, 0 waiting).',
                'Upstash Redis ping 4ms; zero command errors.',
              ],
            };
            inc.rootCause = rca;
            inc.status = 'Planning';
            inc.tokensUsed += 1520;
            setNode(inc.dagNodes, 'diag', { state: 'completed', meta: 'CONF 0.96', latencyMs: 1840 });
            setNode(inc.dagNodes, 'skill', { state: 'completed', meta: 'LOADED v1.3' });
            setNode(inc.dagNodes, 'remed', { state: 'active', meta: 'DRAFTING PLAN' });
            setEdge(inc.dagEdges, 'e-t-d', { active: false, completed: true });
            setEdge(inc.dagEdges, 'e-d-r', { active: true });
            setEdge(inc.dagEdges, 'e-s-r', { completed: true });
          },
        },
        {
          delayMs: 1150,
          stage: 'AwaitingApproval',
          eventType: 'approval.requested',
          payload: { tier: 2, tool: 'rollback_release', payloadSha256: payloadSha },
          audit: {
            agentId: 'a2a-remediation',
            mcpServer: 'mcp-runtime-ops',
            toolName: 'rollback_release',
            tier: 2,
            verdict: 'BlockForApproval',
            argsRedactedJson: '{"service":"sentinelops-checkout","from":"v2.4.0","to":"v2.3.1"}',
            idempotencyKey: 'idem-bd-rb-v231',
            latencyMs: 14,
            tokensUsed: 1240,
          },
          mutate: (inc, nowIso) => {
            const action = {
              actionId: `act-${inc.id}-rb`,
              mcpServer: 'mcp-runtime-ops',
              toolName: 'rollback_release',
              argumentsJson: JSON.stringify({
                service: 'sentinelops-checkout',
                fromVersion: 'v2.4.0',
                targetVersion: 'v2.3.1',
                drainSeconds: 5,
              }),
              tier: 2 as const,
              rollbackToolName: 'deploy_release',
              rollbackArgumentsJson: JSON.stringify({
                service: 'sentinelops-checkout',
                targetVersion: 'v2.4.0',
              }),
              blastRadiusSummary: 'Recycles sentinelops-checkout IIS worker (~4s cold start). Zero DB migration affected.',
              idempotencyKey: `idem-${inc.id.toLowerCase()}-rb-v231`,
              payloadSha256: payloadSha,
            };
            const plan: RemediationPlan = {
              incidentId: inc.id,
              skillName: 'deploy-regression-rollback',
              skillVersion: '1.3.0',
              rationale: 'Rollback to verified release v2.3.1 restores idempotency header immediately.',
              actions: [action],
            };
            const approval: ApprovalRequest = {
              id: `apr-${inc.id.toLowerCase()}`,
              incidentId: inc.id,
              action,
              payloadSha256: payloadSha,
              tier: 2,
              status: 'Pending',
              requestedAt: nowIso,
              expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
            };
            inc.plan = plan;
            inc.approval = approval;
            inc.status = 'AwaitingApproval';
            inc.tokensUsed += 1240;
            setNode(inc.dagNodes, 'remed', { state: 'completed', meta: 'SHA-256 SEALED', latencyMs: 1290 });
            setNode(inc.dagNodes, 'gate', { state: 'waiting', meta: 'REQUESTPORT PAUSE' });
            setEdge(inc.dagEdges, 'e-d-r', { active: false, completed: true });
            setEdge(inc.dagEdges, 'e-r-g', { active: true });
          },
        },
      ],
      postApprovalSteps: [
        {
          delayMs: 500,
          stage: 'Executing',
          eventType: 'mcp.call',
          payload: { tool: 'rollback_release', targetVersion: 'v2.3.1' },
          mutate: (inc) => {
            inc.status = 'Executing';
            setNode(inc.dagNodes, 'gate', { state: 'completed', meta: 'ACK VERIFIED' });
            setNode(inc.dagNodes, 'mcp', { state: 'active', meta: 'ROLLING BACK' });
            setEdge(inc.dagEdges, 'e-r-g', { active: false, completed: true });
            setEdge(inc.dagEdges, 'e-g-m', { active: true });
          },
        },
        {
          delayMs: 1400,
          stage: 'Verifying',
          eventType: 'verification.soak',
          payload: { windowSec: 45, errorRatePct: 0.21 },
          audit: {
            agentId: 'a2a-remediation',
            mcpServer: 'mcp-runtime-ops',
            toolName: 'rollback_release',
            tier: 2,
            verdict: 'Allow',
            argsRedactedJson: '{"service":"sentinelops-checkout","targetVersion":"v2.3.1","digestVerified":true}',
            idempotencyKey: 'idem-bd-rb-v231-exec',
            latencyMs: 1780,
            tokensUsed: 380,
          },
          mutate: (inc) => {
            inc.status = 'Verifying';
            inc.tokensUsed += 380;
            setNode(inc.dagNodes, 'mcp', { state: 'completed', meta: 'v2.3.1 LIVE', latencyMs: 1780 });
            setNode(inc.dagNodes, 'verify', { state: 'active', meta: 'SOAK 45s' });
            setEdge(inc.dagEdges, 'e-g-m', { active: false, completed: true });
            setEdge(inc.dagEdges, 'e-m-v', { active: true });
          },
        },
        {
          delayMs: 1500,
          stage: 'Resolved',
          eventType: 'incident.resolved',
          payload: { sloRecovered: true, errorRatePct: 0.14, p95LatencyMs: 136 },
          mutate: (inc, nowIso) => {
            const mttr = Math.max(
              15,
              Math.round((new Date(nowIso).getTime() - new Date(inc.startedAt).getTime()) / 1000),
            );
            const verification: VerificationResult = {
              incidentId: inc.id,
              sloRecovered: true,
              errorRatePct: 0.14,
              p95LatencyMs: 136,
              summary: 'SLO soak green: 5xx dropped 7.92% -> 0.14%, p95 latency 136ms.',
              grafanaAnnotationUrl: `${env.grafanaUrl}/dashboards`,
              postmortemMarkdown: `### ${inc.id} Postmortem — Bad Deploy v2.4.0\n- **Trigger**: \`CheckoutHighErrorRate\` (5xx 7.92% > 5.00%)\n- **Root Cause**: Commit \`f19d04a8c2e1\` skipped \`X-Idempotency-Key\` on initial gateway call.\n- **Action**: Approved Tier 2 rollback to \`v2.3.1\` via \`mcp-runtime-ops.rollback_release\`.\n- **Verification**: 45s SLO soak green (0.14% 5xx, 136ms p95).\n- **Follow-up**: Add integration test enforcing \`X-Idempotency-Key\` header on all checkout calls.`,
            };
            inc.verification = verification;
            inc.status = 'Resolved';
            inc.resolvedAt = nowIso;
            inc.mttrSeconds = mttr;
            inc.tokensUsed += 420;
            setNode(inc.dagNodes, 'verify', { state: 'completed', meta: '0.14% / 136ms', latencyMs: 45080 });
            setEdge(inc.dagEdges, 'e-m-v', { active: false, completed: true });
          },
        },
      ],
    };
  }

  if (scenarioId === 'code-bug') {
    const payloadSha =
      'c2d4e6f80192837465ab5cd4ef3120987654fedcba9876543210abcdef123456';

    return {
      initialIncident: (id, nowIso) => {
        const dag = makeBaseDag('PromoV2NullRef', 'csharp-null-guard-pr', 'open_fix_pr', 1);
        return {
          id,
          title: 'enable_promo_v2 NullReferenceException spike',
          scenarioId,
          status: 'AlertReceived',
          category: 'Unknown',
          severity: 'warning',
          serviceName: 'sentinelops-checkout',
          startedAt: nowIso,
          tokensUsed: 0,
          tokenBudget: 12000,
          alert: {
            alertFingerprint: `fp-${id.toLowerCase()}-promo`,
            serviceName: 'sentinelops-checkout',
            severity: 'warning',
            summary: 'NullReferenceException in PromoV2Calculator.Evaluate (rate 3.1%)',
            firedAt: nowIso,
            traceCorrelationId: '11223344556677889900aabbccddeeff',
            labels: { env: 'prod', flag: 'enable_promo_v2' },
          },
          dagNodes: dag.nodes,
          dagEdges: dag.edges,
          timeline: [],
        };
      },
      preApprovalSteps: [
        {
          delayMs: 800,
          stage: 'Triaging',
          eventType: 'a2a.message',
          payload: { agent: 'a2a-triage', message: 'Grouping NullReferenceException traces.' },
          mutate: (inc) => {
            inc.status = 'Triaging';
            inc.tokensUsed += 510;
            setNode(inc.dagNodes, 'alert', { state: 'completed' });
            setNode(inc.dagNodes, 'triage', { state: 'active', meta: 'RUNNING' });
            setEdge(inc.dagEdges, 'e-a-t', { active: false, completed: true });
          },
        },
        {
          delayMs: 1100,
          stage: 'Diagnosing',
          eventType: 'stage.completed',
          payload: { agent: 'a2a-triage', category: 'CodeException' },
          mutate: (inc) => {
            inc.classification = {
              incidentId: inc.id,
              category: 'CodeException',
              severity: 'warning',
              summary: 'Unhandled null DiscountRule on legacy promo codes.',
              blastRadius: 'Cart promo validation returns 500 for 3.1% of requests.',
              dedupeRationale: 'New exception signature hash.',
            };
            inc.category = 'CodeException';
            inc.status = 'Diagnosing';
            inc.tokensUsed += 780;
            setNode(inc.dagNodes, 'triage', { state: 'completed', meta: 'ES256 VERIFIED', latencyMs: 580 });
            setNode(inc.dagNodes, 'diag', { state: 'active', meta: 'LOKI + GIT' });
            setEdge(inc.dagEdges, 'e-t-d', { active: true });
          },
        },
        {
          delayMs: 1300,
          stage: 'Planning',
          eventType: 'mcp.call',
          payload: { tool: 'read_git_source', path: 'src/Promo/PromoV2Calculator.cs' },
          audit: {
            agentId: 'a2a-diagnostics',
            mcpServer: 'mcp-github',
            toolName: 'read_git_source',
            tier: 0,
            verdict: 'Allow',
            argsRedactedJson: '{"repo":"anktsrkr/sentinelops-checkout-demo","path":"src/Promo/PromoV2Calculator.cs"}',
            idempotencyKey: 'idem-cb-git-01',
            latencyMs: 290,
            tokensUsed: 1410,
          },
          mutate: (inc, nowIso) => {
            inc.rootCause = {
              incidentId: inc.id,
              category: 'CodeException',
              confidence: 0.93,
              summary: 'PromoV2Calculator.cs:48 calls rule.Percentage without null check when enable_promo_v2=true.',
              suspectFlagKey: 'enable_promo_v2',
              evidence: [
                {
                  source: 'loki',
                  query: '{service_name="sentinelops-checkout"} |= "PromoV2Calculator"',
                  summary: '204 stack frames pointing at PromoV2Calculator.cs:48.',
                  timestamp: nowIso,
                },
                {
                  source: 'git',
                  query: 'GET /repos/anktsrkr/sentinelops-checkout-demo/contents/src/Promo/PromoV2Calculator.cs',
                  summary: 'Missing `if (rule is null) return DiscountResult.None;` guard.',
                  timestamp: nowIso,
                  url: env.demoRepoUrl,
                },
              ],
              falsificationChecks: ['Reproduces locally with null DiscountRule payload.'],
            };
            inc.status = 'Planning';
            inc.tokensUsed += 1410;
            setNode(inc.dagNodes, 'diag', { state: 'completed', meta: 'CONF 0.93', latencyMs: 1620 });
            setNode(inc.dagNodes, 'skill', { state: 'completed', meta: 'LOADED v1.3' });
            setNode(inc.dagNodes, 'remed', { state: 'active', meta: 'DRAFTING PR' });
            setEdge(inc.dagEdges, 'e-t-d', { active: false, completed: true });
            setEdge(inc.dagEdges, 'e-d-r', { active: true });
            setEdge(inc.dagEdges, 'e-s-r', { completed: true });
          },
        },
        {
          delayMs: 1100,
          stage: 'Executing',
          eventType: 'policy.audit',
          payload: { tier: 1, verdict: 'Allow', tool: 'open_fix_pr' },
          audit: {
            agentId: 'a2a-remediation',
            mcpServer: 'mcp-github',
            toolName: 'open_fix_pr',
            tier: 1,
            verdict: 'Allow',
            argsRedactedJson: '{"repo":"anktsrkr/sentinelops-checkout-demo","branch":"fix/promo-v2-null-guard","includeXUnitTest":true,"token":"[REDACTED]"}',
            idempotencyKey: 'idem-cb-pr-01',
            latencyMs: 540,
            tokensUsed: 1960,
          },
          mutate: (inc) => {
            inc.plan = {
              incidentId: inc.id,
              skillName: 'csharp-null-guard-pr',
              skillVersion: '1.3.0',
              rationale: 'Tier 1 reversible PR adds null guard + xUnit test without mutating production directly.',
              actions: [
                {
                  actionId: `act-${inc.id}-pr`,
                  mcpServer: 'mcp-github',
                  toolName: 'open_fix_pr',
                  argumentsJson: JSON.stringify({
                    repo: 'anktsrkr/sentinelops-checkout-demo',
                    branch: 'fix/promo-v2-null-guard',
                    files: ['src/Promo/PromoV2Calculator.cs', 'tests/PromoV2CalculatorTests.cs'],
                  }),
                  tier: 1,
                  rollbackToolName: 'close_pr',
                  rollbackArgumentsJson: JSON.stringify({ branch: 'fix/promo-v2-null-guard' }),
                  blastRadiusSummary: 'Draft PR only — zero prod mutation until human merge.',
                  idempotencyKey: `idem-${inc.id.toLowerCase()}-pr`,
                  payloadSha256: payloadSha,
                },
              ],
            };
            inc.prUrl = `${env.demoRepoUrl}/pulls`;
            inc.status = 'Executing';
            inc.tokensUsed += 1960;
            setNode(inc.dagNodes, 'remed', { state: 'completed', meta: 'DIFF READY', latencyMs: 1180 });
            setNode(inc.dagNodes, 'gate', { state: 'completed', meta: 'T1 AUTO-ALLOW' });
            setNode(inc.dagNodes, 'mcp', { state: 'active', meta: 'OPENING PR' });
            setEdge(inc.dagEdges, 'e-d-r', { active: false, completed: true });
            setEdge(inc.dagEdges, 'e-r-g', { completed: true });
            setEdge(inc.dagEdges, 'e-g-m', { active: true });
          },
        },
        {
          delayMs: 1300,
          stage: 'Resolved',
          eventType: 'incident.resolved',
          payload: { sloRecovered: true, prUrl: `${env.demoRepoUrl}/pulls` },
          mutate: (inc, nowIso) => {
            const mttr = Math.max(
              10,
              Math.round((new Date(nowIso).getTime() - new Date(inc.startedAt).getTime()) / 1000),
            );
            inc.verification = {
              incidentId: inc.id,
              sloRecovered: true,
              errorRatePct: 0.08,
              p95LatencyMs: 112,
              summary: 'Tier 1 PR opened on sentinelops-checkout-demo with passing xUnit regression spec.',
              grafanaAnnotationUrl: `${env.grafanaUrl}/dashboards`,
              postmortemMarkdown: `### ${inc.id} Summary — Code Exception PR\n- **Flag**: \`enable_promo_v2\`\n- **Root Cause**: Null dereference in \`PromoV2Calculator.cs:48\`.\n- **Mitigation**: Policy auto-approved Tier 1 \`mcp-github.open_fix_pr\` with xUnit test.\n- **Next**: Review and merge draft PR in \`anktsrkr/sentinelops-checkout-demo\`.`,
            };
            inc.status = 'Resolved';
            inc.resolvedAt = nowIso;
            inc.mttrSeconds = mttr;
            setNode(inc.dagNodes, 'mcp', { state: 'completed', meta: 'PR DRAFTED', latencyMs: 540 });
            setNode(inc.dagNodes, 'verify', { state: 'completed', meta: 'xUNIT PASS' });
            setEdge(inc.dagEdges, 'e-g-m', { active: false, completed: true });
            setEdge(inc.dagEdges, 'e-m-v', { completed: true });
          },
        },
      ],
      postApprovalSteps: [],
    };
  }

  // pool-exhaustion
  const payloadSha =
    '3e9b17c4d8a2056f1234567890abcdef11223344556677889900aabbccddeeff';

  return {
    initialIncident: (id, nowIso) => {
      const dag = makeBaseDag('DbPoolSaturated', 'db-pool-exhaustion-mitigate', 'disable_flag_cycle_pool', 2);
      return {
        id,
        title: 'enable_unbounded_cart_sync pool exhaustion',
        scenarioId,
        status: 'AlertReceived',
        category: 'Unknown',
        severity: 'critical',
        serviceName: 'sentinelops-checkout',
        startedAt: nowIso,
        tokensUsed: 0,
        tokenBudget: 12000,
        alert: {
          alertFingerprint: `fp-${id.toLowerCase()}-pool`,
          serviceName: 'sentinelops-checkout',
          severity: 'critical',
          summary: 'Neon Npgsql pool 60/60 active; 47 queued connections > 5s',
          firedAt: nowIso,
          traceCorrelationId: 'aa55bb66cc77dd88ee99ff0011223344',
          labels: { env: 'prod', flag: 'enable_unbounded_cart_sync', db: 'neon' },
        },
        dagNodes: dag.nodes,
        dagEdges: dag.edges,
        timeline: [],
      };
    },
    preApprovalSteps: [
      {
        delayMs: 850,
        stage: 'Triaging',
        eventType: 'a2a.message',
        payload: { agent: 'a2a-triage', message: 'Classifying DB pool saturation alert.' },
        mutate: (inc) => {
          inc.status = 'Triaging';
          inc.tokensUsed += 590;
          setNode(inc.dagNodes, 'alert', { state: 'completed' });
          setNode(inc.dagNodes, 'triage', { state: 'active', meta: 'RUNNING' });
          setEdge(inc.dagEdges, 'e-a-t', { active: false, completed: true });
        },
      },
      {
        delayMs: 1150,
        stage: 'Diagnosing',
        eventType: 'stage.completed',
        payload: { agent: 'a2a-triage', category: 'ConfigResourceDegradation' },
        mutate: (inc) => {
          inc.classification = {
            incidentId: inc.id,
            category: 'ConfigResourceDegradation',
            severity: 'critical',
            summary: 'Connection pool pinned by concurrent unbounded cart sync queries.',
            blastRadius: 'Checkout p95 latency 4.9s; timeouts escalating.',
            dedupeRationale: 'No open pool saturation incident.',
          };
          inc.category = 'ConfigResourceDegradation';
          inc.status = 'Diagnosing';
          inc.tokensUsed += 910;
          setNode(inc.dagNodes, 'triage', { state: 'completed', meta: 'ES256 VERIFIED', latencyMs: 640 });
          setNode(inc.dagNodes, 'diag', { state: 'active', meta: 'INSPECTING POOL' });
          setEdge(inc.dagEdges, 'e-t-d', { active: true });
        },
      },
      {
        delayMs: 1350,
        stage: 'Planning',
        eventType: 'mcp.call',
        payload: { tool: 'query_neon_stats', activeConnections: 60 },
        audit: {
          agentId: 'a2a-diagnostics',
          mcpServer: 'mcp-observability',
          toolName: 'query_prometheus',
          tier: 0,
          verdict: 'Allow',
          argsRedactedJson: '{"expr":"npgsql_pool_active_connections / npgsql_pool_max_connections"}',
          idempotencyKey: 'idem-pe-prom-01',
          latencyMs: 174,
          tokensUsed: 1480,
        },
        mutate: (inc, nowIso) => {
          inc.rootCause = {
            incidentId: inc.id,
            category: 'ConfigResourceDegradation',
            confidence: 0.95,
            summary: 'Feature flag enable_unbounded_cart_sync opens N parallel reads per cart outside transaction limit.',
            suspectFlagKey: 'enable_unbounded_cart_sync',
            evidence: [
              {
                source: 'prometheus',
                query: 'npgsql_pool_active_connections{service="sentinelops-checkout"}',
                summary: 'Saturated at 60/60 with 47 waiters immediately after flag flip.',
                timestamp: nowIso,
                url: `${env.grafanaUrl}/explore`,
              },
              {
                source: 'runtime',
                query: 'flags/enable_unbounded_cart_sync',
                summary: 'Enabled at 100% rollout 4m prior to alert firing.',
                timestamp: nowIso,
              },
            ],
            falsificationChecks: ['No schema migration or index drop occurred in last 6h.'],
          };
          inc.status = 'Planning';
          inc.tokensUsed += 1480;
          setNode(inc.dagNodes, 'diag', { state: 'completed', meta: 'CONF 0.95', latencyMs: 1920 });
          setNode(inc.dagNodes, 'skill', {
            state: 'completed',
            meta: '2 SKILLS',
            subtitle: 'pool-mitigate + flag-disable',
          });
          setNode(inc.dagNodes, 'remed', { state: 'active', meta: 'PLANNING' });
          setEdge(inc.dagEdges, 'e-t-d', { active: false, completed: true });
          setEdge(inc.dagEdges, 'e-d-r', { active: true });
          setEdge(inc.dagEdges, 'e-s-r', { completed: true });
        },
      },
      {
        delayMs: 1100,
        stage: 'AwaitingApproval',
        eventType: 'approval.requested',
        payload: { tier: 2, tool: 'disable_flag_cycle_pool', payloadSha256: payloadSha },
        audit: {
          agentId: 'a2a-remediation',
          mcpServer: 'mcp-runtime-ops',
          toolName: 'disable_flag_cycle_pool',
          tier: 2,
          verdict: 'BlockForApproval',
          argsRedactedJson: '{"flag":"enable_unbounded_cart_sync","enabled":false,"cyclePool":true}',
          idempotencyKey: 'idem-pe-gate-01',
          latencyMs: 16,
          tokensUsed: 1310,
        },
        mutate: (inc, nowIso) => {
          const action = {
            actionId: `act-${inc.id}-pool`,
            mcpServer: 'mcp-runtime-ops',
            toolName: 'disable_flag_cycle_pool',
            argumentsJson: JSON.stringify({
              flagKey: 'enable_unbounded_cart_sync',
              enabled: false,
              cycleIdleConnections: true,
              service: 'sentinelops-checkout',
            }),
            tier: 2 as const,
            rollbackToolName: 'set_feature_flag',
            rollbackArgumentsJson: JSON.stringify({
              flagKey: 'enable_unbounded_cart_sync',
              enabled: true,
            }),
            blastRadiusSummary: 'Disables unbounded cart sync (falls back to bounded batch) and drains idle Npgsql pool.',
            idempotencyKey: `idem-${inc.id.toLowerCase()}-pool`,
            payloadSha256: payloadSha,
          };
          inc.plan = {
            incidentId: inc.id,
            skillName: 'db-pool-exhaustion-mitigate + feature-flag-canary-disable',
            skillVersion: '1.1.0',
            rationale: 'Cut source of connection fanout via flag disable, then recycle stale pool handles.',
            actions: [action],
          };
          inc.approval = {
            id: `apr-${inc.id.toLowerCase()}`,
            incidentId: inc.id,
            action,
            payloadSha256: payloadSha,
            tier: 2,
            status: 'Pending',
            requestedAt: nowIso,
            expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
          };
          inc.status = 'AwaitingApproval';
          inc.tokensUsed += 1310;
          setNode(inc.dagNodes, 'remed', { state: 'completed', meta: 'SHA-256 SEALED', latencyMs: 1210 });
          setNode(inc.dagNodes, 'gate', { state: 'waiting', meta: 'REQUESTPORT PAUSE' });
          setEdge(inc.dagEdges, 'e-d-r', { active: false, completed: true });
          setEdge(inc.dagEdges, 'e-r-g', { active: true });
        },
      },
    ],
    postApprovalSteps: [
      {
        delayMs: 500,
        stage: 'Executing',
        eventType: 'mcp.call',
        payload: { tool: 'disable_flag_cycle_pool' },
        mutate: (inc) => {
          inc.status = 'Executing';
          setNode(inc.dagNodes, 'gate', { state: 'completed', meta: 'ACK VERIFIED' });
          setNode(inc.dagNodes, 'mcp', { state: 'active', meta: 'CYCLING POOL' });
          setEdge(inc.dagEdges, 'e-r-g', { active: false, completed: true });
          setEdge(inc.dagEdges, 'e-g-m', { active: true });
        },
      },
      {
        delayMs: 1400,
        stage: 'Verifying',
        eventType: 'verification.soak',
        payload: { activeConnections: 12, maxConnections: 60 },
        audit: {
          agentId: 'a2a-remediation',
          mcpServer: 'mcp-runtime-ops',
          toolName: 'disable_flag_cycle_pool',
          tier: 2,
          verdict: 'Allow',
          argsRedactedJson: '{"flag":"enable_unbounded_cart_sync","enabled":false,"digestVerified":true}',
          idempotencyKey: 'idem-pe-exec-01',
          latencyMs: 920,
          tokensUsed: 310,
        },
        mutate: (inc) => {
          inc.status = 'Verifying';
          inc.tokensUsed += 310;
          setNode(inc.dagNodes, 'mcp', { state: 'completed', meta: 'POOL 12/60', latencyMs: 920 });
          setNode(inc.dagNodes, 'verify', { state: 'active', meta: 'SOAK 45s' });
          setEdge(inc.dagEdges, 'e-g-m', { active: false, completed: true });
          setEdge(inc.dagEdges, 'e-m-v', { active: true });
        },
      },
      {
        delayMs: 1400,
        stage: 'Resolved',
        eventType: 'incident.resolved',
        payload: { sloRecovered: true, errorRatePct: 0.16, p95LatencyMs: 148 },
        mutate: (inc, nowIso) => {
          const mttr = Math.max(
            15,
            Math.round((new Date(nowIso).getTime() - new Date(inc.startedAt).getTime()) / 1000),
          );
          inc.verification = {
            incidentId: inc.id,
            sloRecovered: true,
            errorRatePct: 0.16,
            p95LatencyMs: 148,
            summary: 'Flag disabled and pool cycled: active connections dropped 60/60 -> 12/60.',
            grafanaAnnotationUrl: `${env.grafanaUrl}/dashboards`,
            postmortemMarkdown: `### ${inc.id} Postmortem — Pool Exhaustion\n- **Trigger**: \`DbPoolSaturated\` (60/60 active, 47 waiting).\n- **Root Cause**: \`enable_unbounded_cart_sync\` fanned out unthrottled DB reads.\n- **Mitigation**: Tier 2 approved flag disable + pool cycle.\n- **Outcome**: Latency normalized to 148ms p95; pool steady at 12/60.`,
          };
          inc.status = 'Resolved';
          inc.resolvedAt = nowIso;
          inc.mttrSeconds = mttr;
          inc.tokensUsed += 350;
          setNode(inc.dagNodes, 'verify', { state: 'completed', meta: '12/60 POOL OK', latencyMs: 45040 });
          setEdge(inc.dagEdges, 'e-m-v', { active: false, completed: true });
        },
      },
    ],
  };
}
