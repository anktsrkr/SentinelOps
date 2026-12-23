import { useMemo } from 'react';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import {
  Bell,
  Bot,
  CheckCircle2,
  ExternalLink,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react';
import type { IncidentDagNode, IncidentRecord } from '../types/contracts';
import { formatDuration, formatUtcTime, tierLabel } from '../lib/format';
import { StatusChip, statusToShortLabel, statusToTone } from './StatusChip';

type DagFlowNode = Node<{ node: IncidentDagNode }, 'sentinelNode'>;

const NODE_POSITIONS: Record<string, { x: number; y: number }> = {
  alert: { x: 20, y: 120 },
  triage: { x: 220, y: 120 },
  diag: { x: 420, y: 120 },
  remed: { x: 620, y: 120 },
  skill: { x: 620, y: 10 },
  gate: { x: 830, y: 120 },
  mcp: { x: 1040, y: 120 },
  verify: { x: 1240, y: 120 },
};

function SentinelNodeCard({ data }: NodeProps<DagFlowNode>) {
  const n = data.node;
  const isWaiting = n.state === 'waiting';
  const isActive = n.state === 'active';
  const isDone = n.state === 'completed';
  const isFailed = n.state === 'failed' || n.state === 'denied';

  const borderClass = isWaiting
    ? 'border-[#9A6300] animate-request-port bg-[#FBF0D9]'
    : isActive
      ? 'border-[#D94414] bg-[#FAF8F4]'
      : isFailed
        ? 'border-[#B42323] bg-[#FAE5E5]'
        : isDone
          ? 'border-[#1C1A17] bg-[#FAF8F4]'
          : 'border-[#D2CBC0] bg-[#FAF8F4]/70';

  const pipColor = isWaiting
    ? 'bg-[#9A6300]'
    : isActive
      ? 'bg-[#D94414]'
      : isFailed
        ? 'bg-[#B42323]'
        : isDone
          ? 'bg-[#156E52]'
          : 'bg-[#C9C1B4]';

  const Icon =
    n.kind === 'alert'
      ? Bell
      : n.kind === 'a2a'
        ? Bot
        : n.kind === 'skill'
          ? Sparkles
          : n.kind === 'approval'
            ? ShieldAlert
            : n.kind === 'mcp'
              ? Wrench
              : CheckCircle2;

  return (
    <div className={`w-[172px] rounded-[2px] border px-2.5 py-2 text-[#1C1A17] ${borderClass}`}>
      <Handle
        type="target"
        position={Position.Left}
        className="!w-1.5 !h-1.5 !rounded-[1px] !bg-[#1C1A17] !border-none"
      />
      <Handle
        type="target"
        id="top"
        position={Position.Top}
        className="!w-1.5 !h-1.5 !rounded-[1px] !bg-[#5E584E] !border-none"
      />

      <div className="flex items-center justify-between gap-1.5">
        <div className="flex items-center gap-1 min-w-0">
          <Icon className="w-3 h-3 shrink-0 text-[#5E584E]" strokeWidth={1.5} />
          <span className="font-mono text-[9px] uppercase tracking-[0.06em] text-[#5E584E]">
            {n.kind}
          </span>
        </div>
        <span className={`w-2 h-2 rounded-[1px] shrink-0 ${pipColor}`} />
      </div>

      <div className="mt-1 font-display text-[13px] font-bold leading-tight truncate">
        {n.label}
      </div>
      <div className="text-[10px] text-[#5E584E] truncate">{n.subtitle}</div>

      <div className="mt-1.5 pt-1.5 border-t border-[#D2CBC0] flex items-center justify-between gap-1 font-mono text-[9px] text-[#5E584E] tabular-nums">
        <span className="truncate">{n.meta ?? (n.state === 'idle' ? 'STANDBY' : n.state.toUpperCase())}</span>
        {n.tier !== undefined ? (
          <span className="shrink-0 font-semibold text-[#1C1A17]">T{n.tier}</span>
        ) : n.latencyMs !== undefined ? (
          <span className="shrink-0">{n.latencyMs}ms</span>
        ) : null}
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className="!w-1.5 !h-1.5 !rounded-[1px] !bg-[#1C1A17] !border-none"
      />
      <Handle
        type="source"
        id="bottom"
        position={Position.Bottom}
        className="!w-1.5 !h-1.5 !rounded-[1px] !bg-[#5E584E] !border-none"
      />
    </div>
  );
}

const nodeTypes = {
  sentinelNode: SentinelNodeCard,
};

function PostmortemBlock({ markdown }: { markdown: string }) {
  const lines = markdown.split('\n').filter((l) => l.trim().length > 0);
  return (
    <div className="space-y-1.5 text-[12px] leading-relaxed text-[#1C1A17]">
      {lines.map((line, i) => {
        if (line.startsWith('### ')) {
          return (
            <h4 key={i} className="font-display text-[14px] font-bold tracking-[0.02em] uppercase">
              {line.slice(4)}
            </h4>
          );
        }
        if (line.startsWith('- ')) {
          const body = line.slice(2).replace(/\*\*(.*?)\*\*/g, '$1').replace(/`/g, '');
          return (
            <div key={i} className="flex items-start gap-2 font-mono text-[11px] text-[#1C1A17]">
              <span className="text-[#D94414] mt-0.5">▪</span>
              <span>{body}</span>
            </div>
          );
        }
        return <p key={i}>{line}</p>;
      })}
    </div>
  );
}

export function IncidentDagView({
  incident,
  onOpenApproval,
}: {
  incident: IncidentRecord | null;
  onOpenApproval: () => void;
}) {
  const { nodes, edges } = useMemo<{ nodes: DagFlowNode[]; edges: Edge[] }>(() => {
    if (!incident) return { nodes: [], edges: [] };

    const rfNodes: DagFlowNode[] = incident.dagNodes.map((n) => ({
      id: n.id,
      type: 'sentinelNode',
      position: NODE_POSITIONS[n.id] ?? { x: 0, y: 0 },
      data: { node: n },
      draggable: false,
      selectable: true,
    }));

    const rfEdges: Edge[] = incident.dagEdges.map((e) => {
      const isSkillEdge = e.source === 'skill';
      const stroke = e.active ? '#D94414' : e.completed ? '#1C1A17' : '#C9C1B4';
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        sourceHandle: isSkillEdge ? 'bottom' : undefined,
        targetHandle: isSkillEdge ? 'top' : undefined,
        label: e.label,
        type: 'smoothstep',
        className: e.active ? 'dag-edge-active' : undefined,
        style: {
          stroke,
          strokeWidth: e.active ? 2 : 1.25,
        },
        labelStyle: {
          fill: '#5E584E',
          fontSize: 9,
          fontFamily: '"Azeret Mono", monospace',
        },
        labelBgStyle: {
          fill: '#FAF8F4',
          stroke: '#D2CBC0',
          strokeWidth: 0.75,
        },
        labelBgPadding: [4, 2] as [number, number],
      };
    });

    return { nodes: rfNodes, edges: rfEdges };
  }, [incident]);

  if (!incident) {
    return (
      <div className="p-6 font-mono text-[12px] text-[#5E584E]">
        SELECT AN INCIDENT FROM THE LEDGER.
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full min-h-0 overflow-y-auto">
      {/* Header strip */}
      <div className="px-4 py-3 bg-[#FAF8F4] border-b border-[#D2CBC0] flex flex-wrap items-start justify-between gap-3 shrink-0">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[12px] font-semibold text-[#1C1A17]">
              {incident.id}
            </span>
            <StatusChip
              label={statusToShortLabel(incident.status)}
              tone={statusToTone(incident.status)}
            />
            <span className="font-mono text-[10px] text-[#5E584E] uppercase">
              {incident.serviceName}
            </span>
            <span className="font-mono text-[10px] text-[#5E584E] tabular-nums">
              {formatUtcTime(incident.startedAt)}
            </span>
          </div>
          <h2 className="mt-1 text-[16px] font-semibold tracking-[-0.02em] text-[#1C1A17]">
            {incident.title}
          </h2>
          <p className="mt-0.5 text-[12px] text-[#5E584E]">{incident.alert.summary}</p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <div className="px-2.5 py-1.5 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px] text-right">
            <div className="micro-label">BUDGET</div>
            <div className="font-mono text-[11px] font-medium text-[#1C1A17] tabular-nums">
              {incident.tokensUsed}/{incident.tokenBudget} tok
            </div>
          </div>
          {incident.mttrSeconds !== undefined && (
            <div className="px-2.5 py-1.5 bg-[#E2F2EC] border border-[#156E52]/35 rounded-[2px] text-right">
              <div className="micro-label !text-[#156E52]">MTTR</div>
              <div className="font-display text-[15px] font-bold text-[#156E52] leading-tight tabular-nums">
                {formatDuration(incident.mttrSeconds)}
              </div>
            </div>
          )}
          {incident.approval?.status === 'Pending' && (
            <button
              type="button"
              onClick={onOpenApproval}
              className="cursor-pointer px-3 py-2 rounded-[2px] bg-[#D94414] hover:bg-[#BD390F] text-[#FAF8F4] font-display text-[12px] font-semibold tracking-[0.06em] uppercase"
            >
              REVIEW GATE →
            </button>
          )}
        </div>
      </div>

      {/* React Flow DAG Canvas */}
      <div className="relative h-[290px] sm:h-[310px] w-full border-b border-[#D2CBC0] shrink-0">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.14 }}
          nodesDraggable={false}
          nodesConnectable={false}
          proOptions={{ hideAttribution: false }}
        >
          <Background variant={BackgroundVariant.Dots} gap={18} size={1.2} color="#C9C1B4" />
          <Controls showInteractive={false} />
        </ReactFlow>
        <div className="absolute top-2.5 right-3 pointer-events-none px-2 py-1 bg-[#FAF8F4]/95 border border-[#D2CBC0] rounded-[2px] font-mono text-[9px] text-[#5E584E] uppercase">
          TRACE {incident.alert.traceCorrelationId.slice(0, 12)}…
        </div>
      </div>

      {/* Lower Details Grid: RCA + Evidence + Timeline / Postmortem */}
      <div className="p-4 grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Diagnostics / RCA */}
        <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] flex flex-col">
          <div className="px-3 py-2 border-b border-[#D2CBC0] flex items-center justify-between">
            <span className="micro-label">ROOT-CAUSE &amp; EVIDENCE CHAIN</span>
            {incident.rootCause && (
              <span className="font-mono text-[10px] text-[#156E52] font-semibold tabular-nums">
                CONF {Math.round(incident.rootCause.confidence * 100)}%
              </span>
            )}
          </div>
          <div className="p-3 space-y-3">
            {incident.rootCause ? (
              <>
                <p className="text-[12px] text-[#1C1A17] leading-relaxed">
                  {incident.rootCause.summary}
                </p>
                <div className="flex flex-wrap gap-2">
                  {incident.rootCause.suspectCommitSha && (
                    <span className="font-mono text-[10px] px-2 py-0.5 bg-[#E7E2D8] border border-[#D2CBC0] rounded-[2px]">
                      COMMIT {incident.rootCause.suspectCommitSha}
                    </span>
                  )}
                  {incident.rootCause.suspectFlagKey && (
                    <span className="font-mono text-[10px] px-2 py-0.5 bg-[#E7E2D8] border border-[#D2CBC0] rounded-[2px]">
                      FLAG {incident.rootCause.suspectFlagKey}
                    </span>
                  )}
                </div>
                <div className="space-y-2">
                  {incident.rootCause.evidence.map((ev, i) => (
                    <div
                      key={i}
                      className="p-2 bg-[#E7E2D8] border border-[#D2CBC0] rounded-[2px]"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-display text-[10px] font-bold uppercase tracking-[0.06em] text-[#2B5B73]">
                          {ev.source}
                        </span>
                        {ev.url && (
                          <a
                            href={ev.url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 font-mono text-[9px] text-[#5E584E] hover:text-[#D94414]"
                          >
                            OPEN <ExternalLink className="w-2.5 h-2.5" strokeWidth={1.5} />
                          </a>
                        )}
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-[#1C1A17] break-all">
                        {ev.query}
                      </div>
                      <div className="mt-1 text-[11px] text-[#5E584E]">{ev.summary}</div>
                    </div>
                  ))}
                </div>
                {incident.rootCause.falsificationChecks.length > 0 && (
                  <div className="pt-2 border-t border-[#D2CBC0]">
                    <div className="micro-label mb-1">FALSIFICATION CHECKS</div>
                    {incident.rootCause.falsificationChecks.map((check, i) => (
                      <div key={i} className="font-mono text-[10px] text-[#5E584E]">
                        ✓ {check}
                      </div>
                    ))}
                  </div>
                )}
              </>
            ) : (
              <div className="font-mono text-[11px] text-[#5E584E]">
                Awaiting diagnostics report from a2a-diagnostics…
              </div>
            )}
          </div>
        </div>

        {/* Remediation / Verification / Postmortem */}
        <div className="space-y-4">
          <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px]">
            <div className="px-3 py-2 border-b border-[#D2CBC0] flex items-center justify-between">
              <span className="micro-label">VERIFICATION &amp; POSTMORTEM</span>
              {incident.verification?.grafanaAnnotationUrl && (
                <a
                  href={incident.verification.grafanaAnnotationUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-mono text-[10px] text-[#D94414] hover:underline"
                >
                  GRAFANA ANNOTATION <ExternalLink className="w-2.5 h-2.5" strokeWidth={1.5} />
                </a>
              )}
            </div>
            <div className="p-3 space-y-2.5">
              {incident.verification ? (
                <>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="p-2 bg-[#E2F2EC] border border-[#156E52]/30 rounded-[2px]">
                      <div className="micro-label !text-[#156E52]">SLO</div>
                      <div className="font-display text-[15px] font-bold text-[#156E52]">
                        {incident.verification.sloRecovered ? 'RECOVERED' : 'DEGRADED'}
                      </div>
                    </div>
                    <div className="p-2 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px]">
                      <div className="micro-label">5XX RATE</div>
                      <div className="font-display text-[15px] font-bold tabular-nums">
                        {incident.verification.errorRatePct.toFixed(2)}%
                      </div>
                    </div>
                    <div className="p-2 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px]">
                      <div className="micro-label">P95 LAT</div>
                      <div className="font-display text-[15px] font-bold tabular-nums">
                        {incident.verification.p95LatencyMs}ms
                      </div>
                    </div>
                  </div>
                  <p className="text-[12px] text-[#5E584E]">{incident.verification.summary}</p>
                  {incident.prUrl && (
                    <a
                      href={incident.prUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] border border-[#1C1A17] bg-[#F2EFE9] hover:bg-[#E7E2D8] font-mono text-[10px] text-[#1C1A17]"
                    >
                      VIEW DRAFT PR <ExternalLink className="w-3 h-3" strokeWidth={1.5} />
                    </a>
                  )}
                  {incident.verification.postmortemMarkdown && (
                    <div className="p-2.5 bg-[#E7E2D8] border border-[#D2CBC0] rounded-[2px]">
                      <PostmortemBlock markdown={incident.verification.postmortemMarkdown} />
                    </div>
                  )}
                </>
              ) : (
                <div className="font-mono text-[11px] text-[#5E584E]">
                  {incident.plan
                    ? `Plan ready (${incident.plan.skillName} · ${tierLabel(incident.plan.actions[0]?.tier ?? 0)}). Pending execution & 45s soak.`
                    : 'No verification artifact yet.'}
                </div>
              )}
            </div>
          </div>

          {/* Live SSE event trace for selected incident */}
          <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px]">
            <div className="px-3 py-2 border-b border-[#D2CBC0] flex items-center justify-between">
              <span className="micro-label">EVENT STREAM (SSE)</span>
              <span className="font-mono text-[10px] text-[#5E584E] tabular-nums">
                {incident.timeline.length} events
              </span>
            </div>
            <div className="max-h-[180px] overflow-y-auto divide-y divide-[#D2CBC0]/70 font-mono text-[10px]">
              {incident.timeline.length === 0 ? (
                <div className="p-3 text-[#5E584E]">
                  Historical seeded incident — trigger a live scenario to watch SSE events stream.
                </div>
              ) : (
                incident.timeline.map((evt) => (
                  <div key={evt.eventId} className="px-3 py-1.5 flex items-start gap-2">
                    <span className="text-[#5E584E] shrink-0 tabular-nums">
                      {formatUtcTime(evt.timestamp)}
                    </span>
                    <span className="text-[#D94414] font-semibold shrink-0">{evt.type}</span>
                    <span className="text-[#1C1A17] truncate">
                      {JSON.stringify(evt.payload)}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
