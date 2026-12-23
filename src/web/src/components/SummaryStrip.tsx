import type { DashboardSummary } from '../types/contracts';
import { formatDuration, formatTokens } from '../lib/format';

export function SummaryStrip({ summary }: { summary: DashboardSummary }) {
  const cells = [
    {
      label: 'ACTIVE INCIDENTS',
      value: String(summary.activeIncidents),
      accent: summary.activeIncidents > 0 ? 'text-[#D94414]' : 'text-[#1C1A17]',
      sub: `${summary.resolvedCount} resolved`,
    },
    {
      label: 'PENDING APPROVAL',
      value: String(summary.pendingApprovals),
      accent: summary.pendingApprovals > 0 ? 'text-[#9A6300]' : 'text-[#1C1A17]',
      sub: summary.pendingApprovals > 0 ? 'RequestPort paused' : 'no gates waiting',
    },
    {
      label: 'MEDIAN MTTR',
      value: formatDuration(summary.medianMttrSeconds),
      accent: 'text-[#1C1A17]',
      sub: 'alert → SLO soak',
    },
    {
      label: 'AUTO-CONTAINED',
      value: `${summary.autoContainedPct}%`,
      accent: 'text-[#156E52]',
      sub: 'SLO verified',
    },
    {
      label: 'TOKENS USED',
      value: formatTokens(summary.tokensUsedTotal),
      accent: 'text-[#1C1A17]',
      sub: 'cumulative session',
    },
    {
      label: 'HOOK DENIES',
      value: String(summary.hookDeniesCount),
      accent: summary.hookDeniesCount > 0 ? 'text-[#B42323]' : 'text-[#1C1A17]',
      sub: 'fail-closed blocks',
    },
  ];

  return (
    <section
      aria-label="Operational summary KPIs"
      className="bg-[#FAF8F4] border-b border-[#D2CBC0] grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 shrink-0"
    >
      {cells.map((cell, idx) => (
        <div
          key={cell.label}
          className={`px-4 py-2.5 flex flex-col justify-between min-w-0 ${
            idx > 0 ? 'border-l border-[#D2CBC0]' : ''
          }`}
        >
          <span className="micro-label truncate">{cell.label}</span>
          <div className="mt-1 flex items-baseline gap-2">
            <span className={`font-display text-[22px] font-bold leading-none tabular-nums ${cell.accent}`}>
              {cell.value}
            </span>
            <span className="font-mono text-[10px] text-[#5E584E] truncate">{cell.sub}</span>
          </div>
        </div>
      ))}
    </section>
  );
}
