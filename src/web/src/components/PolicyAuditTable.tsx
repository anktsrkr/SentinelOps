import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { PolicyAuditEntry, PolicyVerdict, RiskTier } from '../types/contracts';
import { formatUtcTime } from '../lib/format';
import { StatusChip, tierToTone, verdictToTone } from './StatusChip';

export function PolicyAuditTable({ entries }: { entries: PolicyAuditEntry[] }) {
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | PolicyVerdict>('ALL');
  const [tierFilter, setTierFilter] = useState<'ALL' | RiskTier>('ALL');
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((row) => {
      if (verdictFilter !== 'ALL' && row.verdict !== verdictFilter) return false;
      if (tierFilter !== 'ALL' && row.tier !== tierFilter) return false;
      if (!q) return true;
      return (
        row.incidentId.toLowerCase().includes(q) ||
        row.agentId.toLowerCase().includes(q) ||
        row.mcpServer.toLowerCase().includes(q) ||
        row.toolName.toLowerCase().includes(q) ||
        row.argsRedactedJson.toLowerCase().includes(q)
      );
    });
  }, [entries, verdictFilter, tierFilter, query]);

  return (
    <div className="p-4 flex flex-col gap-3 h-full min-h-0">
      <div className="flex flex-wrap items-center justify-between gap-3 pb-2 border-b border-[#D2CBC0] shrink-0">
        <div>
          <div className="micro-label">APPEND-ONLY AGENTHOOKS LEDGER</div>
          <h2 className="text-[16px] font-semibold tracking-[-0.02em] text-[#1C1A17]">
            Policy Verdicts &amp; MCP Tool Audit
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search
              className="w-3.5 h-3.5 text-[#5E584E] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
              strokeWidth={1.5}
            />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search tool, agent, incident..."
              className="pl-8 pr-2.5 py-1.5 w-[200px] bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] text-[11px] focus:outline-none focus:border-[#1C1A17]"
            />
          </div>

          <select
            aria-label="Filter by verdict"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value as 'ALL' | PolicyVerdict)}
            className="px-2 py-1.5 bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] font-mono text-[10px] text-[#1C1A17] focus:outline-none focus:border-[#1C1A17]"
          >
            <option value="ALL">ALL VERDICTS</option>
            <option value="Allow">Allow</option>
            <option value="BlockForApproval">BlockForApproval</option>
            <option value="DenyUnknownTool">DenyUnknownTool</option>
            <option value="DenyBudget">DenyBudget</option>
          </select>

          <select
            aria-label="Filter by risk tier"
            value={tierFilter === 'ALL' ? 'ALL' : String(tierFilter)}
            onChange={(e) =>
              setTierFilter(e.target.value === 'ALL' ? 'ALL' : (Number(e.target.value) as RiskTier))
            }
            className="px-2 py-1.5 bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] font-mono text-[10px] text-[#1C1A17] focus:outline-none focus:border-[#1C1A17]"
          >
            <option value="ALL">ALL TIERS</option>
            <option value="0">T0 READ-ONLY</option>
            <option value="1">T1 REVERSIBLE</option>
            <option value="2">T2 PROD MUTATION</option>
          </select>
        </div>
      </div>

      <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] overflow-auto flex-1 min-h-0">
        <table className="w-full border-collapse text-left min-w-[920px]">
          <thead className="sticky top-0 bg-[#E7E2D8] border-b border-[#D2CBC0] z-10">
            <tr>
              <th className="px-3 py-2 micro-label">TIME (UTC)</th>
              <th className="px-3 py-2 micro-label">INCIDENT</th>
              <th className="px-3 py-2 micro-label">AGENT / SERVER</th>
              <th className="px-3 py-2 micro-label">TOOL</th>
              <th className="px-3 py-2 micro-label">TIER</th>
              <th className="px-3 py-2 micro-label">VERDICT</th>
              <th className="px-3 py-2 micro-label">REDACTED ARGS</th>
              <th className="px-3 py-2 micro-label text-right">LAT</th>
              <th className="px-3 py-2 micro-label text-right">TOK</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#D2CBC0] font-mono text-[11px]">
            {filtered.map((row) => (
              <tr key={row.id} className="hover:bg-[#F2EFE9]/70 align-top">
                <td className="px-3 py-2 text-[#5E584E] whitespace-nowrap tabular-nums">
                  {formatUtcTime(row.timestamp)}
                </td>
                <td className="px-3 py-2 text-[#1C1A17] whitespace-nowrap font-medium">
                  {row.incidentId}
                </td>
                <td className="px-3 py-2 whitespace-nowrap">
                  <div className="text-[#1C1A17]">{row.agentId}</div>
                  <div className="text-[10px] text-[#5E584E]">{row.mcpServer}</div>
                </td>
                <td className="px-3 py-2 text-[#1C1A17] whitespace-nowrap">{row.toolName}</td>
                <td className="px-3 py-2 whitespace-nowrap">
                  <StatusChip label={`T${row.tier}`} tone={tierToTone(row.tier)} />
                </td>
                <td className="px-3 py-2 whitespace-nowrap">
                  <StatusChip label={row.verdict} tone={verdictToTone(row.verdict)} />
                </td>
                <td className="px-3 py-2 max-w-[300px]">
                  <div className="px-1.5 py-0.5 bg-[#E7E2D8] border border-[#D2CBC0] rounded-[2px] text-[10px] text-[#1C1A17] break-all">
                    {row.argsRedactedJson}
                  </div>
                </td>
                <td className="px-3 py-2 text-right whitespace-nowrap tabular-nums text-[#5E584E]">
                  {row.latencyMs}ms
                </td>
                <td className="px-3 py-2 text-right whitespace-nowrap tabular-nums text-[#1C1A17]">
                  {row.tokensUsed}
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={9} className="px-3 py-6 text-center text-[#5E584E]">
                  NO AUDIT ROWS MATCH FILTER.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
