import type {
  AgentCardStatus,
  ApprovalDecision,
  DashboardSnapshot,
  IncidentRecord,
  PolicyAuditEntry,
  ScenarioId,
  SseEvent,
} from '../types/contracts';
import type { DecideApprovalInput, DecideApprovalResult, SentinelOpsClient } from './client';
import {
  computeSummary,
  createSeedAgents,
  createSeedAuditLog,
  createSeedIncidents,
} from '../mocks/seed';
import { buildScenarioBlueprint, type ScenarioStep } from '../mocks/scenarios';

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export class MockSentinelOpsClient implements SentinelOpsClient {
  public readonly mode = 'mock' as const;

  private incidents: IncidentRecord[] = [];
  private agents: AgentCardStatus[] = [];
  private auditLog: PolicyAuditEntry[] = [];
  private listeners = new Set<(event: SseEvent) => void>();
  private timers = new Set<number>();
  private pendingPostSteps = new Map<string, ScenarioStep[]>();
  private nextIncNumber = 2042;
  private eventSeq = 1;
  private auditSeq = 910;

  constructor() {
    this.seed();
  }

  private seed(): void {
    this.clearTimers();
    this.incidents = createSeedIncidents();
    this.agents = createSeedAgents();
    this.auditLog = createSeedAuditLog();
    this.pendingPostSteps.clear();
  }

  private clearTimers(): void {
    for (const id of this.timers) {
      window.clearTimeout(id);
    }
    this.timers.clear();
  }

  private emit(event: SseEvent): void {
    for (const cb of this.listeners) {
      cb(event);
    }
  }

  private makeEvent(
    incidentId: string,
    type: SseEvent['type'],
    stage: SseEvent['stage'],
    payload: Record<string, unknown>,
  ): SseEvent {
    return {
      eventId: `evt-${this.eventSeq++}`,
      incidentId,
      type,
      stage,
      payload,
      timestamp: new Date().toISOString(),
    };
  }

  private bumpAgentTask(agentId: string, state: AgentCardStatus['lastTaskState']): void {
    const agent = this.agents.find((a) => a.agentId === agentId);
    if (agent) {
      agent.taskCount += 1;
      agent.lastTaskState = state;
      agent.lastSignedAt = new Date().toISOString();
    }
  }

  private scheduleSteps(incidentId: string, steps: ScenarioStep[]): void {
    let elapsed = 0;
    for (const step of steps) {
      elapsed += step.delayMs;
      const timerId = window.setTimeout(() => {
        this.timers.delete(timerId);
        const inc = this.incidents.find((i) => i.id === incidentId);
        if (!inc) return;
        const nowIso = new Date().toISOString();
        step.mutate(inc, nowIso);

        if (step.audit) {
          this.auditLog.unshift({
            id: `aud-${this.auditSeq++}`,
            incidentId: inc.id,
            timestamp: nowIso,
            ...step.audit,
          });
        }

        if (step.stage === 'Triaging') this.bumpAgentTask('a2a-triage', 'working');
        if (step.stage === 'Diagnosing') {
          this.bumpAgentTask('a2a-triage', 'completed');
          this.bumpAgentTask('a2a-diagnostics', 'working');
        }
        if (step.stage === 'Planning') {
          this.bumpAgentTask('a2a-diagnostics', 'completed');
          this.bumpAgentTask('a2a-remediation', 'working');
        }
        if (step.stage === 'AwaitingApproval') {
          this.bumpAgentTask('a2a-remediation', 'input-required');
        }
        if (step.stage === 'Verifying') {
          this.bumpAgentTask('a2a-remediation', 'completed');
          this.bumpAgentTask('a2a-verification', 'working');
        }
        if (step.stage === 'Resolved') {
          this.bumpAgentTask('a2a-verification', 'completed');
        }

        const evt = this.makeEvent(inc.id, step.eventType, step.stage, step.payload);
        inc.timeline.push(evt);
        this.emit(evt);
      }, elapsed);
      this.timers.add(timerId);
    }
  }

  async getSnapshot(): Promise<DashboardSnapshot> {
    return clone({
      incidents: this.incidents,
      agents: this.agents,
      auditLog: this.auditLog,
      summary: computeSummary(this.incidents, this.auditLog),
    });
  }

  async getIncidents(): Promise<IncidentRecord[]> {
    return clone(this.incidents);
  }

  async getIncident(id: string): Promise<IncidentRecord | null> {
    const found = this.incidents.find((i) => i.id === id);
    return found ? clone(found) : null;
  }

  async getAgents(): Promise<AgentCardStatus[]> {
    return clone(this.agents);
  }

  async getAuditLog(): Promise<PolicyAuditEntry[]> {
    return clone(this.auditLog);
  }

  async triggerDemo(scenarioId: ScenarioId, actor: string): Promise<IncidentRecord> {
    const blueprint = buildScenarioBlueprint(scenarioId);
    const id = `INC-${this.nextIncNumber++}`;
    const nowIso = new Date().toISOString();
    const inc = blueprint.initialIncident(id, nowIso);

    const startEvt = this.makeEvent(id, 'alert.received', 'AlertReceived', {
      scenarioId,
      triggeredBy: actor,
    });
    inc.timeline.push(startEvt);

    this.incidents.unshift(inc);
    if (blueprint.postApprovalSteps.length > 0) {
      this.pendingPostSteps.set(id, blueprint.postApprovalSteps);
    }

    this.emit(startEvt);
    this.scheduleSteps(id, blueprint.preApprovalSteps);

    return clone(inc);
  }

  async decideApproval(input: DecideApprovalInput): Promise<DecideApprovalResult> {
    const inc = this.incidents.find((i) => i.id === input.incidentId);
    if (!inc || !inc.approval || inc.approval.id !== input.approvalId) {
      return { accepted: false, error: 'Approval request not found.' };
    }

    if (inc.approval.status !== 'Pending') {
      return { accepted: false, error: `Approval already ${inc.approval.status}.` };
    }

    const nowIso = new Date().toISOString();
    if (new Date(inc.approval.expiresAt).getTime() <= Date.now()) {
      inc.approval.status = 'Expired';
      inc.status = 'EscalatedHuman';
      const expEvt = this.makeEvent(inc.id, 'incident.escalated', 'EscalatedHuman', {
        reason: 'TTL expired',
      });
      inc.timeline.push(expEvt);
      this.emit(expEvt);
      return { accepted: false, error: 'Approval TTL expired — escalated to human on-call.' };
    }

    // Fail-closed SHA-256 verification
    if (input.approved && input.payloadSha256 !== inc.approval.payloadSha256) {
      this.auditLog.unshift({
        id: `aud-${this.auditSeq++}`,
        incidentId: inc.id,
        agentId: 'policy-hook',
        mcpServer: inc.approval.action.mcpServer,
        toolName: inc.approval.action.toolName,
        tier: inc.approval.tier,
        verdict: 'DenyUnknownTool',
        argsRedactedJson: JSON.stringify({
          reason: 'SHA-256 mismatch — execution blocked fail-closed',
          expected: inc.approval.payloadSha256.slice(0, 16),
          received: input.payloadSha256.slice(0, 16),
        }),
        idempotencyKey: `${inc.approval.action.idempotencyKey}-tamper`,
        latencyMs: 2,
        tokensUsed: 0,
        timestamp: nowIso,
      });

      const gateNode = inc.dagNodes.find((n) => n.id === 'gate');
      if (gateNode) {
        gateNode.state = 'denied';
        gateNode.meta = 'SHA-256 MISMATCH';
      }

      this.emit(
        this.makeEvent(inc.id, 'policy.audit', inc.status, {
          verdict: 'DenyHashMismatch',
          expected: inc.approval.payloadSha256,
          received: input.payloadSha256,
        }),
      );

      return {
        accepted: false,
        error: 'SHA-256 mismatch — execution blocked fail-closed.',
      };
    }

    const decision: ApprovalDecision = {
      approvalId: input.approvalId,
      incidentId: input.incidentId,
      approved: input.approved,
      payloadSha256: input.payloadSha256,
      actor: input.actor,
      channel: 'dashboard',
      rationale: input.rationale,
      decidedAt: nowIso,
    };

    inc.approval.status = input.approved ? 'Approved' : 'Rejected';
    inc.approval.decidedBy = input.actor;
    inc.approval.decisionChannel = 'dashboard';
    inc.approval.rationale = input.rationale;

    const evt = this.makeEvent(inc.id, 'approval.decided', inc.status, {
      approved: input.approved,
      actor: input.actor,
      digestPrefix: input.payloadSha256.slice(0, 12),
    });
    inc.timeline.push(evt);
    this.emit(evt);

    if (input.approved) {
      const postSteps = this.pendingPostSteps.get(inc.id) ?? [];
      this.pendingPostSteps.delete(inc.id);
      this.scheduleSteps(inc.id, postSteps);
    } else {
      this.pendingPostSteps.delete(inc.id);
      inc.status = 'EscalatedHuman';
      const gateNode = inc.dagNodes.find((n) => n.id === 'gate');
      if (gateNode) {
        gateNode.state = 'failed';
        gateNode.meta = 'REJECTED BY OPS';
      }
      const edge = inc.dagEdges.find((e) => e.id === 'e-r-g');
      if (edge) {
        edge.active = false;
        edge.completed = true;
      }
      this.bumpAgentTask('a2a-remediation', 'failed');
      const escEvt = this.makeEvent(inc.id, 'incident.escalated', 'EscalatedHuman', {
        actor: input.actor,
        rationale: input.rationale ?? 'Operator rejected Tier 2 mutation.',
      });
      inc.timeline.push(escEvt);
      this.emit(escEvt);
    }

    return { accepted: true, decision };
  }

  async resetMock(): Promise<DashboardSnapshot> {
    this.seed();
    this.emit(this.makeEvent('SYSTEM', 'stage.completed', 'Resolved', { reset: true }));
    return this.getSnapshot();
  }

  subscribeEvents(onEvent: (event: SseEvent) => void): () => void {
    this.listeners.add(onEvent);
    return () => {
      this.listeners.delete(onEvent);
    };
  }
}
