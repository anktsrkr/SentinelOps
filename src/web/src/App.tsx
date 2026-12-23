import { useCallback, useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import type { ScenarioId } from './types/contracts';
import { apiClient } from './api';
import { useOperatorAuth } from './lib/auth';
import { DemoControlBar } from './components/DemoControlBar';
import { SummaryStrip } from './components/SummaryStrip';
import { IncidentList } from './components/IncidentList';
import { IncidentDagView } from './components/IncidentDagView';
import { ApprovalConsole } from './components/ApprovalConsole';
import { A2AInspector } from './components/A2AInspector';
import { PolicyAuditTable } from './components/PolicyAuditTable';

type ViewTab = 'dag' | 'approval' | 'a2a' | 'audit';

export function App() {
  const queryClient = useQueryClient();
  const { actorLabel } = useOperatorAuth();
  const [activeTab, setActiveTab] = useState<ViewTab>('dag');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busyScenario, setBusyScenario] = useState<ScenarioId | null>(null);
  const [banner, setBanner] = useState<{ text: string; tone: 'info' | 'warn' | 'fail' } | null>(
    null,
  );

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['dashboard'],
    queryFn: () => apiClient.getSnapshot(),
  });

  useEffect(() => {
    const unsubscribe = apiClient.subscribeEvents((evt) => {
      void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      if (evt.type === 'approval.requested') {
        setBanner({
          text: `${evt.incidentId} paused at RequestPort Tier 2 Approval Gate — inspect SHA-256 digest.`,
          tone: 'warn',
        });
      } else if (evt.type === 'incident.resolved') {
        setBanner({
          text: `${evt.incidentId} resolved — SLO soak verified green.`,
          tone: 'info',
        });
      } else if (evt.type === 'incident.escalated') {
        setBanner({
          text: `${evt.incidentId} escalated to human on-call.`,
          tone: 'fail',
        });
      }
    });
    return unsubscribe;
  }, [queryClient]);

  useEffect(() => {
    if (!data?.incidents.length) return;
    if (!selectedId || !data.incidents.some((i) => i.id === selectedId)) {
      setSelectedId(data.incidents[0].id);
    }
  }, [data, selectedId]);

  const handleTrigger = useCallback(
    async (scenarioId: ScenarioId) => {
      setBusyScenario(scenarioId);
      setBanner(null);
      try {
        const inc = await apiClient.triggerDemo(scenarioId, actorLabel);
        await queryClient.invalidateQueries({ queryKey: ['dashboard'] });
        setSelectedId(inc.id);
        setActiveTab('dag');
        setBanner({
          text: `Triggered ${scenarioId} → ${inc.id}. Streaming SSE workflow events.`,
          tone: 'info',
        });
      } catch (err) {
        setBanner({
          text: err instanceof Error ? err.message : 'Failed to trigger scenario.',
          tone: 'fail',
        });
      } finally {
        setBusyScenario(null);
      }
    },
    [actorLabel, queryClient],
  );

  const handleReset = useCallback(async () => {
    await apiClient.resetMock();
    await queryClient.invalidateQueries({ queryKey: ['dashboard'] });
    setSelectedId(null);
    setActiveTab('dag');
    setBanner({ text: 'Mock workspace reset to seeded history.', tone: 'info' });
  }, [queryClient]);

  const handleDecide = useCallback(
    async (opts: {
      approvalId: string;
      incidentId: string;
      approved: boolean;
      payloadSha256: string;
      rationale?: string;
    }) => {
      const res = await apiClient.decideApproval({
        ...opts,
        actor: actorLabel,
      });
      await queryClient.invalidateQueries({ queryKey: ['dashboard'] });
      return res;
    },
    [actorLabel, queryClient],
  );

  const selectedIncident =
    data?.incidents.find((i) => i.id === selectedId) ?? data?.incidents[0] ?? null;

  return (
    <div className="h-screen w-screen overflow-hidden flex flex-col bg-[#F2EFE9] text-[#1C1A17]">
      <DemoControlBar
        onTrigger={handleTrigger}
        onReset={handleReset}
        busyScenario={busyScenario}
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        pendingApprovalCount={data?.summary.pendingApprovals ?? 0}
      />

      {data && <SummaryStrip summary={data.summary} />}

      {banner && (
        <div
          className={`px-4 py-1.5 border-b border-[#D2CBC0] flex items-center justify-between gap-3 font-mono text-[11px] shrink-0 ${
            banner.tone === 'warn'
              ? 'bg-[#FBF0D9] text-[#9A6300]'
              : banner.tone === 'fail'
                ? 'bg-[#FAE5E5] text-[#B42323]'
                : 'bg-[#E4EEF2] text-[#2B5B73]'
          }`}
        >
          <span className="truncate">{banner.text}</span>
          <div className="flex items-center gap-3 shrink-0">
            {banner.tone === 'warn' && (
              <button
                type="button"
                onClick={() => setActiveTab('approval')}
                className="cursor-pointer font-display font-bold uppercase tracking-[0.06em] underline"
              >
                OPEN GATE
              </button>
            )}
            <button
              type="button"
              onClick={() => setBanner(null)}
              className="cursor-pointer text-[10px] uppercase tracking-[0.06em] opacity-80 hover:opacity-100"
            >
              DISMISS
            </button>
          </div>
        </div>
      )}

      {isLoading && (
        <div className="flex-1 flex items-center justify-center font-mono text-[12px] text-[#5E584E]">
          INITIALIZING SENTINELOPS CONTROL PLANE…
        </div>
      )}

      {isError && (
        <div className="flex-1 flex items-center justify-center p-6">
          <div className="bg-[#FAE5E5] border border-[#B42323] rounded-[2px] p-4 font-mono text-[12px] text-[#B42323]">
            FAILED TO LOAD SNAPSHOT: {error instanceof Error ? error.message : 'Unknown error'}
          </div>
        </div>
      )}

      {data && (
        <main className="flex-1 min-h-0 flex flex-col lg:flex-row overflow-hidden">
          {(activeTab === 'dag' || activeTab === 'approval') && (
            <IncidentList
              incidents={data.incidents}
              selectedId={selectedIncident?.id ?? null}
              onSelect={(id) => {
                setSelectedId(id);
              }}
            />
          )}

          <section className="flex-1 min-w-0 min-h-0 bg-[#F2EFE9] overflow-hidden">
            {activeTab === 'dag' && (
              <IncidentDagView
                incident={selectedIncident}
                onOpenApproval={() => setActiveTab('approval')}
              />
            )}
            {activeTab === 'approval' && (
              <ApprovalConsole incident={selectedIncident} onDecide={handleDecide} />
            )}
            {activeTab === 'a2a' && <A2AInspector agents={data.agents} />}
            {activeTab === 'audit' && <PolicyAuditTable entries={data.auditLog} />}
          </section>
        </main>
      )}
    </div>
  );
}

export default App;
