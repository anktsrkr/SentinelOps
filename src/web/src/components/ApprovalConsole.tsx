import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Lock,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import type { IncidentRecord } from '../types/contracts';
import {
  copyText,
  formatCountdown,
  formatUtcTime,
  prettyJson,
  shortDigest,
  tierLabel,
} from '../lib/format';
import { OperatorSignInButton, useOperatorAuth } from '../lib/auth';
import { StatusChip } from './StatusChip';

function tamperHex(hex: string): string {
  const last = hex.slice(-1);
  const flipped = last === 'a' ? 'b' : 'a';
  return hex.slice(0, -1) + flipped;
}

export function ApprovalConsole({
  incident,
  onDecide,
}: {
  incident: IncidentRecord | null;
  onDecide: (opts: {
    approvalId: string;
    incidentId: string;
    approved: boolean;
    payloadSha256: string;
    rationale?: string;
  }) => Promise<{ accepted: boolean; error?: string }>;
}) {
  const { isSignedIn } = useOperatorAuth();
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [simulateTamper, setSimulateTamper] = useState(false);
  const [rationale, setRationale] = useState('');
  const [feedback, setFeedback] = useState<{ tone: 'ok' | 'fail'; text: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const approval = incident?.approval;

  useEffect(() => {
    setSimulateTamper(false);
    setFeedback(null);
    setRationale('');
  }, [approval?.id]);

  useEffect(() => {
    if (!approval || approval.status !== 'Pending') return;
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [approval]);

  if (!incident || !approval) {
    return (
      <div className="p-6 max-w-2xl">
        <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] p-5 space-y-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#156E52]" strokeWidth={1.5} />
            <span className="font-display text-[14px] font-bold uppercase tracking-[0.04em]">
              No Tier 2 Approval Gate Active
            </span>
          </div>
          <p className="text-[12px] text-[#5E584E] leading-relaxed">
            {incident
              ? `${incident.id} did not pause at a RequestPort Tier 2 mutation gate.`
              : 'Select an incident with a pending or historical RequestPort gate.'}{' '}
            Trigger <span className="font-mono text-[#1C1A17]">bad-deploy</span> or{' '}
            <span className="font-mono text-[#1C1A17]">pool-exhaustion</span> from the top bar to
            inspect a live SHA-256 digest approval gate.
          </p>
        </div>
      </div>
    );
  }

  const isPending = approval.status === 'Pending';
  const countdown = formatCountdown(approval.expiresAt, nowMs);
  const submittedDigest = simulateTamper
    ? tamperHex(approval.payloadSha256)
    : approval.payloadSha256;
  const digestMatch = submittedDigest === approval.payloadSha256;

  async function handleCopy() {
    if (!approval) return;
    const ok = await copyText(approval.payloadSha256);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }
  }

  async function submitDecision(approved: boolean) {
    if (!approval || !incident) return;
    setSubmitting(true);
    setFeedback(null);
    const res = await onDecide({
      approvalId: approval.id,
      incidentId: incident.id,
      approved,
      payloadSha256: submittedDigest,
      rationale: rationale.trim() || undefined,
    });
    setSubmitting(false);
    if (res.accepted) {
      setFeedback({
        tone: 'ok',
        text: approved
          ? 'DIGEST VERIFIED — execution resumed on mcp-runtime-ops.'
          : 'REJECTED — incident transitioned to EscalatedHuman.',
      });
    } else {
      setFeedback({
        tone: 'fail',
        text: res.error ?? 'Decision rejected.',
      });
    }
  }

  return (
    <div className="p-4 max-w-5xl space-y-4 overflow-y-auto h-full">
      {/* Gate header */}
      <div
        className={`bg-[#FAF8F4] border rounded-[2px] p-4 flex flex-wrap items-start justify-between gap-4 ${
          isPending ? 'border-[#9A6300] animate-request-port' : 'border-[#D2CBC0]'
        }`}
      >
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldAlert
              className={`w-4 h-4 ${isPending ? 'text-[#9A6300]' : 'text-[#5E584E]'}`}
              strokeWidth={1.5}
            />
            <span className="font-display text-[16px] font-bold uppercase tracking-[0.03em]">
              RequestPort Gate · {approval.action.toolName}
            </span>
            <StatusChip label={tierLabel(approval.tier)} tone="warn" />
            <StatusChip
              label={approval.status.toUpperCase()}
              tone={
                approval.status === 'Pending'
                  ? 'warn'
                  : approval.status === 'Approved'
                    ? 'ok'
                    : 'fail'
              }
            />
          </div>
          <div className="font-mono text-[11px] text-[#5E584E]">
            {incident.id} · SERVER {approval.action.mcpServer} · IDEM{' '}
            {approval.action.idempotencyKey}
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="px-3 py-1.5 bg-[#E7E2D8] border border-[#D2CBC0] rounded-[2px] text-right">
            <div className="micro-label">TTL COUNTDOWN</div>
            <div
              className={`font-mono text-[15px] font-semibold tabular-nums ${
                !isPending
                  ? 'text-[#5E584E]'
                  : countdown.expired
                    ? 'text-[#B42323]'
                    : 'text-[#9A6300]'
              }`}
            >
              {isPending ? countdown.label : approval.status.toUpperCase()}
            </div>
          </div>
        </div>
      </div>

      {/* SHA-256 integrity strip */}
      <div
        className={`border rounded-[2px] p-3 flex flex-wrap items-center justify-between gap-3 ${
          digestMatch
            ? 'bg-[#E2F2EC] border-[#156E52]/40'
            : 'bg-[#FAE5E5] border-[#B42323]/50'
        }`}
      >
        <div className="min-w-0 space-y-0.5">
          <div className="flex items-center gap-2">
            {digestMatch ? (
              <ShieldCheck className="w-3.5 h-3.5 text-[#156E52]" strokeWidth={1.75} />
            ) : (
              <ShieldX className="w-3.5 h-3.5 text-[#B42323]" strokeWidth={1.75} />
            )}
            <span
              className={`font-display text-[11px] font-bold uppercase tracking-[0.06em] ${
                digestMatch ? 'text-[#156E52]' : 'text-[#B42323]'
              }`}
            >
              {digestMatch
                ? 'SHA-256 DIGEST VERIFIED'
                : 'SHA-256 MISMATCH — EXECUTION WILL BLOCK FAIL-CLOSED'}
            </span>
          </div>
          <div className="font-mono text-[11px] text-[#1C1A17] break-all">
            {submittedDigest}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopy}
            className="cursor-pointer inline-flex items-center gap-1 px-2 py-1 rounded-[2px] border border-[#1C1A17]/30 bg-[#FAF8F4] font-mono text-[10px] hover:border-[#1C1A17]"
          >
            {copied ? <Check className="w-3 h-3 text-[#156E52]" /> : <Copy className="w-3 h-3" />}
            {copied ? 'COPIED' : shortDigest(approval.payloadSha256, 6, 4)}
          </button>

          {isPending && (
            <button
              type="button"
              onClick={() => setSimulateTamper((v) => !v)}
              className={`cursor-pointer inline-flex items-center gap-1 px-2.5 py-1 rounded-[2px] border font-display text-[10px] font-bold uppercase tracking-[0.05em] ${
                simulateTamper
                  ? 'bg-[#B42323] border-[#B42323] text-[#FAF8F4]'
                  : 'bg-[#FAF8F4] border-[#B42323]/60 text-[#B42323] hover:bg-[#FAE5E5]'
              }`}
            >
              <AlertTriangle className="w-3 h-3" strokeWidth={1.75} />
              {simulateTamper ? 'TAMPER ACTIVE' : 'SIMULATE TAMPER'}
            </button>
          )}
        </div>
      </div>

      {/* Arguments vs Rollback Plan */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px]">
          <div className="px-3 py-2 border-b border-[#D2CBC0] flex items-center justify-between">
            <span className="micro-label">PROPOSED MUTATION ARGS</span>
            <span className="font-mono text-[10px] text-[#D94414]">{approval.action.toolName}</span>
          </div>
          <pre className="p-3 m-0 bg-[#E7E2D8] font-mono text-[11px] leading-relaxed overflow-x-auto text-[#1C1A17]">
            {prettyJson(approval.action.argumentsJson)}
          </pre>
        </div>

        <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px]">
          <div className="px-3 py-2 border-b border-[#D2CBC0] flex items-center justify-between">
            <span className="micro-label">PRE-COMPUTED ROLLBACK PLAN</span>
            <span className="font-mono text-[10px] text-[#2B5B73]">
              {approval.action.rollbackToolName}
            </span>
          </div>
          <pre className="p-3 m-0 bg-[#E7E2D8] font-mono text-[11px] leading-relaxed overflow-x-auto text-[#1C1A17]">
            {prettyJson(approval.action.rollbackArgumentsJson)}
          </pre>
        </div>
      </div>

      {/* Blast radius */}
      <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] p-3">
        <div className="micro-label mb-1">BLAST RADIUS</div>
        <p className="text-[12px] text-[#1C1A17]">{approval.action.blastRadiusSummary}</p>
      </div>

      {feedback && (
        <div
          className={`p-3 border rounded-[2px] font-mono text-[11px] ${
            feedback.tone === 'ok'
              ? 'bg-[#E2F2EC] border-[#156E52]/40 text-[#156E52]'
              : 'bg-[#FAE5E5] border-[#B42323]/50 text-[#B42323]'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* Action bar or historical decision record */}
      {isPending ? (
        <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] p-4 space-y-3">
          <div>
            <label htmlFor="approval-rationale" className="micro-label block mb-1">
              OPERATOR RATIONALE (AUDIT RECORD)
            </label>
            <input
              id="approval-rationale"
              type="text"
              value={rationale}
              onChange={(e) => setRationale(e.target.value)}
              placeholder="e.g., Digest checked against v2.3.1 release tag; clear to roll back."
              className="w-full px-3 py-2 bg-[#F2EFE9] border border-[#D2CBC0] rounded-[2px] text-[12px] text-[#1C1A17] focus:outline-none focus:border-[#1C1A17]"
            />
          </div>

          {!isSignedIn ? (
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <div className="flex items-center gap-2 text-[12px] text-[#5E584E]">
                <Lock className="w-3.5 h-3.5" strokeWidth={1.5} />
                <span>Sign in with Clerk to record an operator decision on this Tier 2 gate.</span>
              </div>
              <OperatorSignInButton className="cursor-pointer px-3.5 py-2 rounded-[2px] bg-[#1C1A17] text-[#FAF8F4] font-display text-[12px] font-semibold uppercase tracking-[0.06em] hover:bg-[#D94414] transition-colors">
                SIGN IN TO APPROVE
              </OperatorSignInButton>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={submitting}
                onClick={() => submitDecision(false)}
                className="cursor-pointer px-4 py-2 rounded-[2px] border border-[#B42323] bg-[#FAF8F4] hover:bg-[#FAE5E5] text-[#B42323] font-display text-[12px] font-bold uppercase tracking-[0.06em] disabled:opacity-50"
              >
                REJECT / ESCALATE
              </button>
              <button
                type="button"
                disabled={submitting || countdown.expired}
                onClick={() => submitDecision(true)}
                className="cursor-pointer px-4 py-2 rounded-[2px] border border-[#1C1A17] bg-[#D94414] hover:bg-[#BD390F] text-[#FAF8F4] font-display text-[12px] font-bold uppercase tracking-[0.06em] disabled:opacity-50"
              >
                {simulateTamper ? 'ATTEMPT APPROVE (TAMPERED)' : 'APPROVE & EXECUTE'}
              </button>
            </div>
          )}
        </div>
      ) : (
        <div className="bg-[#FAF8F4] border border-[#D2CBC0] rounded-[2px] p-3 font-mono text-[11px] flex flex-wrap items-center justify-between gap-2 text-[#5E584E]">
          <span>
            DECIDED BY <strong className="text-[#1C1A17]">{approval.decidedBy ?? '—'}</strong> VIA{' '}
            <strong className="text-[#1C1A17]">{approval.decisionChannel ?? 'dashboard'}</strong>
          </span>
          <span>REQ {formatUtcTime(approval.requestedAt)}</span>
          {approval.rationale && <span className="text-[#1C1A17]">“{approval.rationale}”</span>}
        </div>
      )}
    </div>
  );
}
