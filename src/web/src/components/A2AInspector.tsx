import { useState } from 'react';
import { ChevronDown, ChevronRight, ExternalLink, KeyRound, ShieldCheck } from 'lucide-react';
import type { AgentCardStatus } from '../types/contracts';
import { formatRelativeTime } from '../lib/format';
import { StatusChip } from './StatusChip';

function taskStateTone(state: AgentCardStatus['lastTaskState']) {
  if (state === 'completed') return 'ok' as const;
  if (state === 'input-required') return 'warn' as const;
  if (state === 'working') return 'info' as const;
  return 'fail' as const;
}

export function A2AInspector({ agents }: { agents: AgentCardStatus[] }) {
  const [expandedId, setExpandedId] = useState<string | null>(agents[0]?.agentId ?? null);

  return (
    <div className="p-4 space-y-4 overflow-y-auto h-full">
      <div className="flex flex-wrap items-end justify-between gap-2 pb-2 border-b border-[#D2CBC0]">
        <div>
          <div className="micro-label">A2A-DOTNET PREVIEW 5 · SIGNED AGENT CARDS</div>
          <h2 className="text-[16px] font-semibold tracking-[-0.02em] text-[#1C1A17]">
            ES256 Identity &amp; ProtoJSON Task Inspector
          </h2>
        </div>
        <div className="font-mono text-[10px] text-[#5E584E]">
          {agents.filter((a) => a.verified).length}/{agents.length} SIGNATURES VERIFIED
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {agents.map((agent) => {
          const open = expandedId === agent.agentId;
          return (
            <div
              key={agent.agentId}
              className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] flex flex-col"
            >
              <div className="p-3.5 border-b border-[#D2CBC0] space-y-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[12px] font-semibold text-[#1C1A17]">
                        {agent.agentId}
                      </span>
                      <StatusChip
                        label={agent.verified ? 'DIGEST VERIFIED' : 'UNVERIFIED'}
                        tone={agent.verified ? 'ok' : 'fail'}
                      />
                    </div>
                    <div className="text-[12px] text-[#5E584E] mt-0.5">{agent.displayName}</div>
                  </div>
                  <StatusChip label={agent.lastTaskState} tone={taskStateTone(agent.lastTaskState)} />
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 pt-1 font-mono text-[10px]">
                  <div className="p-2 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px]">
                    <div className="micro-label">ALG</div>
                    <div className="text-[#1C1A17] font-semibold mt-0.5 flex items-center gap-1">
                      <ShieldCheck className="w-3 h-3 text-[#156E52]" strokeWidth={1.5} />
                      {agent.signatureAlg}
                    </div>
                  </div>
                  <div className="p-2 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px]">
                    <div className="micro-label">TASKS</div>
                    <div className="text-[#1C1A17] font-semibold mt-0.5 tabular-nums">
                      {agent.taskCount}
                    </div>
                  </div>
                  <div className="p-2 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px] col-span-2 sm:col-span-1">
                    <div className="micro-label">KEY ID</div>
                    <div className="text-[#1C1A17] mt-0.5 flex items-center gap-1 truncate">
                      <KeyRound className="w-3 h-3 text-[#5E584E] shrink-0" strokeWidth={1.5} />
                      <span className="truncate">{agent.keyId}</span>
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-[#5E584E] pt-1">
                  <span className="truncate">{agent.endpointUrl}</span>
                  {agent.jwksUrl && (
                    <a
                      href={agent.jwksUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 text-[#2B5B73] hover:text-[#D94414] shrink-0"
                    >
                      JWKS <ExternalLink className="w-2.5 h-2.5" strokeWidth={1.5} />
                    </a>
                  )}
                </div>
              </div>

              <div className="p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="micro-label">A2A-EXTENSIONS</span>
                  {agent.lastSignedAt && (
                    <span className="font-mono text-[9px] text-[#5E584E]">
                      signed {formatRelativeTime(agent.lastSignedAt)}
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap gap-1">
                  {agent.extensions.map((ext) => (
                    <span
                      key={ext}
                      className="font-mono text-[10px] px-1.5 py-0.5 bg-[#E7E2D8] border border-[#D2CBC0] rounded-[2px] text-[#1C1A17]"
                    >
                      {ext}
                    </span>
                  ))}
                </div>

                <button
                  type="button"
                  onClick={() => setExpandedId(open ? null : agent.agentId)}
                  className="cursor-pointer mt-2 w-full flex items-center justify-between px-2.5 py-1.5 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px] hover:border-[#1C1A17] text-[10px] font-display font-semibold uppercase tracking-[0.06em] text-[#1C1A17]"
                >
                  <span>SAMPLE PROTOJSON PAYLOAD</span>
                  {open ? (
                    <ChevronDown className="w-3.5 h-3.5" strokeWidth={1.5} />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.5} />
                  )}
                </button>

                {open && agent.sampleProtoJson && (
                  <pre className="p-3 m-0 bg-[#E7E2D8] border border-[#D2CBC0] rounded-[2px] font-mono text-[10px] leading-relaxed overflow-x-auto max-h-[260px] text-[#1C1A17]">
                    {agent.sampleProtoJson}
                  </pre>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
