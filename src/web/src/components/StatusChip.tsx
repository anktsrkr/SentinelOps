import type { IncidentStatus, PolicyVerdict, RiskTier } from '../types/contracts';

export type ChipTone = 'ok' | 'warn' | 'info' | 'fail' | 'neutral';

const TONE_STYLES: Record<ChipTone, { wrap: string; pip: string }> = {
  ok: {
    wrap: 'bg-[#E2F2EC] border-[#156E52]/35 text-[#156E52]',
    pip: 'bg-[#156E52]',
  },
  warn: {
    wrap: 'bg-[#FBF0D9] border-[#9A6300]/40 text-[#9A6300]',
    pip: 'bg-[#9A6300]',
  },
  info: {
    wrap: 'bg-[#E4EEF2] border-[#2B5B73]/35 text-[#2B5B73]',
    pip: 'bg-[#2B5B73]',
  },
  fail: {
    wrap: 'bg-[#FAE5E5] border-[#B42323]/40 text-[#B42323]',
    pip: 'bg-[#B42323]',
  },
  neutral: {
    wrap: 'bg-[#E7E2D8] border-[#D2CBC0] text-[#5E584E]',
    pip: 'bg-[#5E584E]',
  },
};

export function StatusChip({
  label,
  tone = 'neutral',
  className = '',
}: {
  label: string;
  tone?: ChipTone;
  className?: string;
}) {
  const s = TONE_STYLES[tone];
  return (
    <span className={`status-chip ${s.wrap} ${className}`}>
      <span className={`status-pip ${s.pip}`} />
      {label}
    </span>
  );
}

export function statusToTone(status: IncidentStatus): ChipTone {
  switch (status) {
    case 'Resolved':
    case 'Postmortem':
      return 'ok';
    case 'AwaitingApproval':
    case 'RollingBack':
      return 'warn';
    case 'EscalatedHuman':
      return 'fail';
    case 'Suppressed':
      return 'neutral';
    default:
      return 'info';
  }
}

export function statusToShortLabel(status: IncidentStatus): string {
  switch (status) {
    case 'AlertReceived':
      return 'ALERT RX';
    case 'AwaitingApproval':
      return 'AWAIT ACK';
    case 'EscalatedHuman':
      return 'ESCALATED';
    case 'RollingBack':
      return 'ROLLBACK';
    default:
      return status.toUpperCase();
  }
}

export function verdictToTone(verdict: PolicyVerdict): ChipTone {
  switch (verdict) {
    case 'Allow':
      return 'ok';
    case 'BlockForApproval':
      return 'warn';
    case 'DenyUnknownTool':
    case 'DenyBudget':
      return 'fail';
  }
}

export function tierToTone(tier: RiskTier): ChipTone {
  if (tier === 0) return 'info';
  if (tier === 1) return 'ok';
  return 'warn';
}
