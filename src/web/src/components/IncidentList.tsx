import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { IncidentCategory, IncidentRecord } from '../types/contracts';
import { formatDuration, formatRelativeTime } from '../lib/format';
import { StatusChip, statusToShortLabel, statusToTone } from './StatusChip';

type FilterMode = 'all' | 'active' | 'approval' | 'resolved' | 'escalated';

const CATEGORY_SHORT: Record<IncidentCategory, string> = {
  Unknown: 'UNCLASSIFIED',
  DeployRegression: 'DEPLOY REG',
  CodeException: 'CODE EXC',
  ConfigResourceDegradation: 'CFG / POOL',
};

const ACTIVE_SET = new Set([
  'AlertReceived',
  'Triaging',
  'Diagnosing',
  'Planning',
  'AwaitingApproval',
  'Executing',
  'Verifying',
  'RollingBack',
]);

export function IncidentList({
  incidents,
  selectedId,
  onSelect,
}: {
  incidents: IncidentRecord[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const [filter, setFilter] = useState<FilterMode>('all');
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (filter === 'active' && !ACTIVE_SET.has(inc.status)) return false;
      if (filter === 'approval' && inc.status !== 'AwaitingApproval') return false;
      if (filter === 'resolved' && inc.status !== 'Resolved' && inc.status !== 'Postmortem') {
        return false;
      }
      if (filter === 'escalated' && inc.status !== 'EscalatedHuman') return false;
      if (!q) return true;
      return (
        inc.id.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        inc.category.toLowerCase().includes(q) ||
        inc.serviceName.toLowerCase().includes(q)
      );
    });
  }, [incidents, filter, query]);

  const filterChips: { id: FilterMode; label: string }[] = [
    { id: 'all', label: 'ALL' },
    { id: 'active', label: 'ACTIVE' },
    { id: 'approval', label: 'ACK' },
    { id: 'resolved', label: 'OK' },
    { id: 'escalated', label: 'ESC' },
  ];

  return (
    <aside className="w-full lg:w-[300px] xl:w-[320px] shrink-0 bg-[#FAF8F4] border-b lg:border-b-0 lg:border-r border-[#D2CBC0] flex flex-col min-h-0 max-h-[300px] lg:max-h-none">
      <div className="p-3 border-b border-[#D2CBC0] space-y-2.5 shrink-0">
        <div className="flex items-center justify-between">
          <span className="micro-label">INCIDENT LEDGER</span>
          <span className="font-mono text-[10px] text-[#5E584E] tabular-nums">
            {filtered.length}/{incidents.length}
          </span>
        </div>

        <div className="relative">
          <Search
            className="w-3.5 h-3.5 text-[#5E584E] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
            strokeWidth={1.5}
          />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter ID, title, category..."
            className="w-full pl-8 pr-2.5 py-1.5 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px] text-[12px] text-[#1C1A17] placeholder:text-[#5E584E]/70 focus:outline-none focus:border-[#1C1A17]"
          />
        </div>

        <div className="flex flex-wrap gap-1">
          {filterChips.map((chip) => {
            const active = filter === chip.id;
            return (
              <button
                key={chip.id}
                type="button"
                onClick={() => setFilter(chip.id)}
                className={`cursor-pointer px-2 py-0.5 rounded-[2px] border text-[10px] font-display font-semibold tracking-[0.06em] uppercase transition-colors ${
                  active
                    ? 'bg-[#1C1A17] border-[#1C1A17] text-[#FAF8F4]'
                    : 'bg-[#F2EFE9] border-[#D2CBC0] text-[#5E584E] hover:border-[#1C1A17] hover:text-[#1C1A17]'
                }`}
              >
                {chip.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="overflow-y-auto flex-1 divide-y divide-[#D2CBC0]">
        {filtered.length === 0 ? (
          <div className="p-4 text-[12px] text-[#5E584E] font-mono">
            NO INCIDENTS MATCH FILTER.
          </div>
        ) : (
          filtered.map((inc) => {
            const selected = inc.id === selectedId;
            const sevColor =
              inc.severity === 'critical'
                ? 'bg-[#B42323]'
                : inc.severity === 'warning'
                  ? 'bg-[#9A6300]'
                  : 'bg-[#2B5B73]';

            return (
              <button
                key={inc.id}
                type="button"
                onClick={() => onSelect(inc.id)}
                className={`cursor-pointer w-full text-left px-3 py-2.5 transition-colors border-l-2 ${
                  selected
                    ? 'bg-[#F2EFE9] border-l-[#D94414]'
                    : 'bg-[#FAF8F4] border-l-transparent hover:bg-[#F2EFE9]/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className={`w-1.5 h-1.5 rounded-[1px] shrink-0 ${sevColor}`} />
                    <span className="font-mono text-[11px] font-medium text-[#1C1A17]">
                      {inc.id}
                    </span>
                    <span className="font-mono text-[9px] text-[#5E584E] border border-[#D2CBC0] px-1 py-0 rounded-[2px] bg-[#FAF8F4]">
                      {CATEGORY_SHORT[inc.category]}
                    </span>
                  </div>
                  <StatusChip
                    label={statusToShortLabel(inc.status)}
                    tone={statusToTone(inc.status)}
                    className="!text-[9px] !py-0 !px-1.5"
                  />
                </div>

                <div className="mt-1 text-[12px] font-medium text-[#1C1A17] leading-snug line-clamp-2">
                  {inc.title}
                </div>

                <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] text-[#5E584E] tabular-nums">
                  <span>{formatRelativeTime(inc.startedAt)}</span>
                  <span>
                    {inc.mttrSeconds !== undefined
                      ? `MTTR ${formatDuration(inc.mttrSeconds)}`
                      : `TOK ${inc.tokensUsed}`}
                  </span>
                </div>
              </button>
            );
          })
        )}
      </div>
    </aside>
  );
}
