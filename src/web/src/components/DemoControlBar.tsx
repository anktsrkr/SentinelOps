import {
  Activity,
  ExternalLink,
  GitBranch,
  Lock,
  Play,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import type { ScenarioId } from '../types/contracts';
import { SCENARIO_CATALOG } from '../mocks/scenarios';
import { env } from '../lib/env';
import { OperatorSignInButton, OperatorUserControl, useOperatorAuth } from '../lib/auth';
import { StatusChip } from './StatusChip';

interface DemoControlBarProps {
  onTrigger: (scenarioId: ScenarioId) => void;
  onReset: () => void;
  busyScenario: ScenarioId | null;
  activeTab: 'dag' | 'approval' | 'a2a' | 'audit';
  onSelectTab: (tab: 'dag' | 'approval' | 'a2a' | 'audit') => void;
  pendingApprovalCount: number;
}

const DEEP_LINKS = [
  { label: 'GRAFANA', href: env.grafanaUrl },
  { label: 'CHECKOUT', href: env.checkoutUrl },
  { label: 'AGENTS', href: env.agentsUrl },
  { label: 'MCP', href: env.mcpUrl },
  { label: 'DEMO REPO', href: env.demoRepoUrl },
];

export function DemoControlBar({
  onTrigger,
  onReset,
  busyScenario,
  activeTab,
  onSelectTab,
  pendingApprovalCount,
}: DemoControlBarProps) {
  const { isSignedIn } = useOperatorAuth();
  const isMock = env.apiMode !== 'live';

  const tabs: { id: 'dag' | 'approval' | 'a2a' | 'audit'; label: string; badge?: number }[] = [
    { id: 'dag', label: 'INCIDENT DAG' },
    { id: 'approval', label: 'APPROVAL CONSOLE', badge: pendingApprovalCount || undefined },
    { id: 'a2a', label: 'A2A INSPECTOR' },
    { id: 'audit', label: 'POLICY AUDIT' },
  ];

  return (
    <header className="bg-[#FAF8F4] border-t-2 border-t-[#1C1A17] border-b border-b-[#D2CBC0] shrink-0">
      {/* Row 1: Brand, Mode, Scenario Triggers, Auth */}
      <div className="px-4 py-2 flex flex-wrap items-center justify-between gap-3 border-b border-[#D2CBC0]">
        <div className="flex items-center gap-3 min-w-0">
          {/* Square geometric instrument logo */}
          <div className="w-7 h-7 bg-[#1C1A17] rounded-[2px] flex items-center justify-center shrink-0">
            <svg viewBox="0 0 24 24" className="w-4 h-4" fill="none" aria-hidden="true">
              <rect x="2" y="2" width="20" height="20" stroke="#FAF8F4" strokeWidth="1.5" />
              <rect x="8" y="8" width="8" height="8" fill="#D94414" />
              <path d="M12 2V8M12 16V22M2 12H8M16 12H22" stroke="#FAF8F4" strokeWidth="1.2" />
            </svg>
          </div>
          <div className="leading-none">
            <div className="flex items-center gap-2">
              <span className="font-display text-[17px] font-bold tracking-[0.04em] text-[#1C1A17] uppercase">
                SentinelOps
              </span>
              <StatusChip
                label={isMock ? 'MOCK MODE' : 'LIVE MODE'}
                tone={isMock ? 'warn' : 'ok'}
              />
            </div>
            <div className="micro-label mt-0.5">AUTONOMOUS SRE CONTROL PLANE</div>
          </div>
        </div>

        {/* Scenario triggers */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="micro-label mr-1 hidden md:inline">SIMULATE:</span>
          {SCENARIO_CATALOG.map((sc) => {
            const isRunning = busyScenario === sc.id;
            const buttonClasses =
              'cursor-pointer inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] border border-[#D2CBC0] bg-[#F2EFE9] hover:border-[#1C1A17] hover:bg-[#E7E2D8] text-[11px] font-display font-semibold tracking-[0.04em] uppercase text-[#1C1A17] transition-colors disabled:opacity-50 disabled:cursor-not-allowed';

            if (!isSignedIn) {
              return (
                <OperatorSignInButton
                  key={sc.id}
                  className="cursor-pointer inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[2px] border border-[#D2CBC0] bg-[#FAF8F4] text-[11px] font-display font-semibold tracking-[0.04em] uppercase text-[#5E584E] hover:border-[#1C1A17] hover:text-[#1C1A17] transition-colors"
                >
                  <Lock className="w-3 h-3" strokeWidth={1.5} />
                  <span>{sc.shortLabel}</span>
                </OperatorSignInButton>
              );
            }

            return (
              <button
                key={sc.id}
                type="button"
                disabled={isRunning}
                onClick={() => onTrigger(sc.id)}
                title={sc.summary}
                className={buttonClasses}
              >
                <Play
                  className={`w-3 h-3 ${sc.id === 'bad-deploy' ? 'text-[#D94414]' : 'text-[#1C1A17]'}`}
                  strokeWidth={1.75}
                />
                <span>{sc.shortLabel}</span>
                <span className="text-[9px] font-mono text-[#5E584E] border-l border-[#D2CBC0] pl-1.5">
                  {sc.tierLabel}
                </span>
              </button>
            );
          })}

          {isMock && (
            isSignedIn ? (
              <button
                type="button"
                onClick={onReset}
                title="Reset mock incidents, approvals, and audit log"
                className="cursor-pointer inline-flex items-center gap-1 px-2 py-1.5 rounded-[2px] border border-[#D2CBC0] bg-[#FAF8F4] hover:border-[#1C1A17] text-[11px] font-display font-semibold tracking-[0.04em] uppercase text-[#5E584E] hover:text-[#1C1A17] transition-colors"
              >
                <RotateCcw className="w-3 h-3" strokeWidth={1.5} />
                <span className="hidden sm:inline">RESET</span>
              </button>
            ) : (
              <OperatorSignInButton className="cursor-pointer inline-flex items-center gap-1 px-2 py-1.5 rounded-[2px] border border-[#D2CBC0] bg-[#FAF8F4] text-[11px] font-display font-semibold tracking-[0.04em] uppercase text-[#5E584E] hover:border-[#1C1A17] transition-colors">
                <RotateCcw className="w-3 h-3" strokeWidth={1.5} />
                <span className="hidden sm:inline">RESET</span>
              </OperatorSignInButton>
            )
          )}

          <div className="ml-1">
            <OperatorUserControl />
          </div>
        </div>
      </div>

      {/* Row 2: View tabs + external deep links */}
      <div className="px-4 flex flex-wrap items-center justify-between gap-2 min-h-[36px]">
        <nav className="flex items-center gap-0 -mb-px" aria-label="Dashboard views">
          {tabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => onSelectTab(tab.id)}
                className={`cursor-pointer inline-flex items-center gap-1.5 px-3 py-2 text-[11px] font-display font-semibold tracking-[0.07em] uppercase border-b-2 transition-colors ${
                  active
                    ? 'border-[#D94414] text-[#1C1A17] bg-[#F2EFE9]/70'
                    : 'border-transparent text-[#5E584E] hover:text-[#1C1A17] hover:bg-[#F2EFE9]/40'
                }`}
              >
                {tab.id === 'dag' && <Activity className="w-3.5 h-3.5" strokeWidth={1.5} />}
                {tab.id === 'approval' && (
                  <ShieldAlert
                    className={`w-3.5 h-3.5 ${tab.badge ? 'text-[#9A6300]' : ''}`}
                    strokeWidth={1.5}
                  />
                )}
                <span>{tab.label}</span>
                {tab.badge !== undefined && (
                  <span className="px-1.5 py-0.5 rounded-[2px] bg-[#9A6300] text-[#FAF8F4] font-mono text-[9px] leading-none tabular-nums">
                    {tab.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center gap-3 py-1 overflow-x-auto">
          <span className="micro-label hidden xl:inline">LINKS:</span>
          {DEEP_LINKS.map((link) => (
            <a
              key={link.label}
              href={link.href}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-mono text-[10px] tracking-[0.04em] text-[#5E584E] hover:text-[#D94414] transition-colors whitespace-nowrap"
            >
              {link.label === 'DEMO REPO' ? (
                <GitBranch className="w-3 h-3" strokeWidth={1.5} />
              ) : (
                <ExternalLink className="w-2.5 h-2.5" strokeWidth={1.5} />
              )}
              {link.label}
            </a>
          ))}
        </div>
      </div>
    </header>
  );
}
