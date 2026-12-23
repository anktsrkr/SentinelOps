import type {
  AgentCardStatus,
  ApprovalDecision,
  DashboardSnapshot,
  IncidentRecord,
  PolicyAuditEntry,
  ScenarioId,
  SseEvent,
} from '../types/contracts';

export interface DecideApprovalInput {
  approvalId: string;
  incidentId: string;
  approved: boolean;
  payloadSha256: string;
  actor: string;
  rationale?: string;
}

export interface DecideApprovalResult {
  accepted: boolean;
  error?: string;
  decision?: ApprovalDecision;
}

export interface SentinelOpsClient {
  readonly mode: 'mock' | 'live';
  getSnapshot(): Promise<DashboardSnapshot>;
  getIncidents(): Promise<IncidentRecord[]>;
  getIncident(id: string): Promise<IncidentRecord | null>;
  getAgents(): Promise<AgentCardStatus[]>;
  getAuditLog(): Promise<PolicyAuditEntry[]>;
  triggerDemo(scenarioId: ScenarioId, actor: string): Promise<IncidentRecord>;
  decideApproval(input: DecideApprovalInput): Promise<DecideApprovalResult>;
  resetMock(): Promise<DashboardSnapshot>;
  subscribeEvents(onEvent: (event: SseEvent) => void): () => void;
}
