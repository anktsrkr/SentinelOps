import type {
  AgentCardStatus,
  DashboardSnapshot,
  IncidentRecord,
  PolicyAuditEntry,
  ScenarioId,
  SseEvent,
} from '../types/contracts';
import type { DecideApprovalInput, DecideApprovalResult, SentinelOpsClient } from './client';
import { env } from '../lib/env';
import { computeSummary } from '../mocks/seed';

export class LiveSentinelOpsClient implements SentinelOpsClient {
  public readonly mode = 'live' as const;
  private readonly baseUrl: string;
  private tokenGetter?: () => Promise<string | null>;

  constructor(baseUrl = env.apiBaseUrl) {
    this.baseUrl = baseUrl;
  }

  public setTokenGetter(getter: () => Promise<string | null>): void {
    this.tokenGetter = getter;
  }

  private async authHeaders(): Promise<HeadersInit> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.tokenGetter) {
      const token = await this.tokenGetter();
      if (token) headers.Authorization = `Bearer ${token}`;
    }
    return headers;
  }

  private async getJson<T>(path: string): Promise<T> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      headers: await this.authHeaders(),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} loading ${path}`);
    }
    return (await res.json()) as T;
  }

  async getSnapshot(): Promise<DashboardSnapshot> {
    const [incidents, agents, auditLog] = await Promise.all([
      this.getIncidents(),
      this.getAgents(),
      this.getAuditLog(),
    ]);
    return {
      incidents,
      agents,
      auditLog,
      summary: computeSummary(incidents, auditLog),
    };
  }

  async getIncidents(): Promise<IncidentRecord[]> {
    return this.getJson<IncidentRecord[]>('/api/incidents');
  }

  async getIncident(id: string): Promise<IncidentRecord | null> {
    const res = await fetch(`${this.baseUrl}/api/incidents/${encodeURIComponent(id)}`, {
      headers: await this.authHeaders(),
    });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`HTTP ${res.status} loading incident ${id}`);
    return (await res.json()) as IncidentRecord;
  }

  async getAgents(): Promise<AgentCardStatus[]> {
    return this.getJson<AgentCardStatus[]>('/api/agents');
  }

  async getAuditLog(): Promise<PolicyAuditEntry[]> {
    return this.getJson<PolicyAuditEntry[]>('/api/audit');
  }

  async triggerDemo(scenarioId: ScenarioId, actor: string): Promise<IncidentRecord> {
    const res = await fetch(`${this.baseUrl}/api/demo/trigger`, {
      method: 'POST',
      headers: await this.authHeaders(),
      body: JSON.stringify({ scenarioId, actor }),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} triggering scenario ${scenarioId}`);
    }
    return (await res.json()) as IncidentRecord;
  }

  async decideApproval(input: DecideApprovalInput): Promise<DecideApprovalResult> {
    const res = await fetch(`${this.baseUrl}/api/approvals/${encodeURIComponent(input.approvalId)}/decide`, {
      method: 'POST',
      headers: await this.authHeaders(),
      body: JSON.stringify(input),
    });
    if (!res.ok) {
      const text = await res.text();
      return { accepted: false, error: text || `HTTP ${res.status}` };
    }
    return (await res.json()) as DecideApprovalResult;
  }

  async resetMock(): Promise<DashboardSnapshot> {
    return this.getSnapshot();
  }

  subscribeEvents(onEvent: (event: SseEvent) => void): () => void {
    const source = new EventSource(`${this.baseUrl}/api/events`);
    source.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data) as SseEvent;
        onEvent(parsed);
      } catch {
        // Ignore malformed keepalive frames.
      }
    };
    return () => {
      source.close();
    };
  }
}
