export type RiskTier = 0 | 1 | 2;

export type IncidentCategory =
  | 'Unknown'
  | 'DeployRegression'
  | 'CodeException'
  | 'ConfigResourceDegradation';

export type IncidentStatus =
  | 'AlertReceived'
  | 'Suppressed'
  | 'Triaging'
  | 'Diagnosing'
  | 'Planning'
  | 'AwaitingApproval'
  | 'Executing'
  | 'Verifying'
  | 'RollingBack'
  | 'Resolved'
  | 'Postmortem'
  | 'EscalatedHuman';

export type ScenarioId = 'bad-deploy' | 'code-bug' | 'pool-exhaustion';

export interface AlertEnvelope {
  alertFingerprint: string;
  serviceName: string;
  severity: 'critical' | 'warning' | 'info';
  summary: string;
  firedAt: string;
  traceCorrelationId: string;
  labels: Record<string, string>;
}

export interface IncidentClassification {
  incidentId: string;
  category: IncidentCategory;
  severity: 'critical' | 'warning' | 'info';
  summary: string;
  blastRadius: string;
  dedupeRationale: string;
}

export type EvidenceSource = 'prometheus' | 'loki' | 'tempo' | 'git' | 'runtime';

export interface EvidenceItem {
  source: EvidenceSource;
  query: string;
  summary: string;
  timestamp: string;
  url?: string;
}

export interface RootCauseReport {
  incidentId: string;
  category: IncidentCategory;
  confidence: number;
  summary: string;
  suspectCommitSha?: string;
  suspectFlagKey?: string;
  evidence: EvidenceItem[];
  falsificationChecks: string[];
}

export interface RemediationAction {
  actionId: string;
  mcpServer: string;
  toolName: string;
  argumentsJson: string;
  tier: RiskTier;
  rollbackToolName: string;
  rollbackArgumentsJson: string;
  blastRadiusSummary: string;
  idempotencyKey: string;
  payloadSha256: string;
}

export interface RemediationPlan {
  incidentId: string;
  skillName: string;
  skillVersion: string;
  rationale: string;
  actions: RemediationAction[];
}

export type ApprovalStatus = 'Pending' | 'Approved' | 'Rejected' | 'Expired';

export interface ApprovalRequest {
  id: string;
  incidentId: string;
  action: RemediationAction;
  payloadSha256: string;
  tier: RiskTier;
  status: ApprovalStatus;
  requestedAt: string;
  expiresAt: string;
  decidedBy?: string;
  decisionChannel?: 'dashboard' | 'slack';
  rationale?: string;
}

export interface ApprovalDecision {
  approvalId: string;
  incidentId: string;
  approved: boolean;
  payloadSha256: string;
  actor: string;
  channel: 'dashboard' | 'slack';
  rationale?: string;
  decidedAt: string;
}

export interface VerificationResult {
  incidentId: string;
  sloRecovered: boolean;
  errorRatePct: number;
  p95LatencyMs: number;
  summary: string;
  postmortemMarkdown?: string;
  grafanaAnnotationUrl?: string;
}

export interface AgentCardStatus {
  agentId: string;
  displayName: string;
  endpointUrl: string;
  signatureAlg: 'ES256';
  keyId: string;
  verified: boolean;
  extensions: string[];
  taskCount: number;
  lastTaskState: 'completed' | 'working' | 'input-required' | 'failed';
  jwksUrl?: string;
  lastSignedAt?: string;
  sampleProtoJson?: string;
}

export type PolicyVerdict =
  | 'Allow'
  | 'BlockForApproval'
  | 'DenyUnknownTool'
  | 'DenyBudget';

export interface PolicyAuditEntry {
  id: string;
  incidentId: string;
  agentId: string;
  mcpServer: string;
  toolName: string;
  tier: RiskTier;
  verdict: PolicyVerdict;
  argsRedactedJson: string;
  idempotencyKey: string;
  latencyMs: number;
  tokensUsed: number;
  timestamp: string;
}

export interface SseEvent {
  eventId: string;
  incidentId: string;
  type:
    | 'alert.received'
    | 'stage.started'
    | 'stage.completed'
    | 'a2a.message'
    | 'mcp.call'
    | 'approval.requested'
    | 'approval.decided'
    | 'verification.soak'
    | 'incident.resolved'
    | 'incident.escalated'
    | 'policy.audit';
  stage: IncidentStatus;
  payload: Record<string, unknown>;
  timestamp: string;
}

export type DagNodeKind =
  | 'alert'
  | 'workflow'
  | 'a2a'
  | 'mcp'
  | 'skill'
  | 'approval'
  | 'verify';

export type DagNodeState =
  | 'idle'
  | 'active'
  | 'completed'
  | 'waiting'
  | 'denied'
  | 'failed';

export interface IncidentDagNode {
  id: string;
  kind: DagNodeKind;
  label: string;
  subtitle: string;
  state: DagNodeState;
  meta?: string;
  latencyMs?: number;
  tier?: RiskTier;
}

export interface IncidentDagEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  active?: boolean;
  completed?: boolean;
}

export interface IncidentRecord {
  id: string;
  title: string;
  scenarioId?: ScenarioId;
  status: IncidentStatus;
  category: IncidentCategory;
  severity: 'critical' | 'warning' | 'info';
  serviceName: string;
  startedAt: string;
  resolvedAt?: string;
  mttrSeconds?: number;
  tokensUsed: number;
  tokenBudget: number;
  alert: AlertEnvelope;
  classification?: IncidentClassification;
  rootCause?: RootCauseReport;
  plan?: RemediationPlan;
  approval?: ApprovalRequest;
  verification?: VerificationResult;
  prUrl?: string;
  dagNodes: IncidentDagNode[];
  dagEdges: IncidentDagEdge[];
  timeline: SseEvent[];
}

export interface DashboardSummary {
  activeIncidents: number;
  resolvedCount: number;
  medianMttrSeconds: number;
  autoContainedPct: number;
  tokensUsedTotal: number;
  hookDeniesCount: number;
  pendingApprovals: number;
}

export interface DashboardSnapshot {
  incidents: IncidentRecord[];
  agents: AgentCardStatus[];
  auditLog: PolicyAuditEntry[];
  summary: DashboardSummary;
}
