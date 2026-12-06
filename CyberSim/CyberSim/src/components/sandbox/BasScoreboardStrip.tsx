import React from 'react';
import { CheckCircle2, FileDown, Radio, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { BasScoreboardState } from '@/simulation/basValidation';

interface BasScoreboardStripProps {
  scoreboard: BasScoreboardState;
  onExportTicket: () => void;
  compact?: boolean;
}

export const BasScoreboardStrip: React.FC<BasScoreboardStripProps> = ({
  scoreboard,
  onExportTicket,
  compact = false,
}) => {
  const prevBadge =
    scoreboard.preventionStatus === 'BLOCKED'
      ? 'bg-emerald-500/15 border-emerald-400/45 text-emerald-300'
      : scoreboard.preventionStatus === 'BYPASSED'
        ? 'bg-rose-500/15 border-rose-400/45 text-rose-300'
        : 'bg-slate-800/80 border-slate-600/50 text-slate-300';

  const detBadge =
    scoreboard.detectionStatus === 'ALERTED'
      ? 'bg-cyan-500/15 border-cyan-400/45 text-cyan-300'
      : 'bg-slate-800/80 border-slate-600/50 text-slate-400';

  const lifeBadge = scoreboard.isGapClosed
    ? 'bg-emerald-500/20 border-emerald-400/50 text-emerald-200'
    : scoreboard.lifecycleStage === 'Mitigation Applied'
      ? 'bg-info/15 border-info/45 text-info'
      : scoreboard.lifecycleStage === 'Baseline Run (Vulnerable)'
        ? 'bg-amber-500/15 border-amber-400/45 text-amber-300'
        : 'bg-slate-800/80 border-slate-600/50 text-slate-300';

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-2 rounded-xl bg-cyber-card/90 border border-cyber-border light-subpanel ${
        compact ? 'px-3 py-2' : 'px-3.5 py-2.5'
      }`}
    >
      <div className="flex flex-wrap items-center gap-2 text-[10.5px] font-mono">
        <span className="text-[10px] uppercase tracking-wider font-bold text-slate-400 mr-1">
          BAS Control Matrix:
        </span>

        {/* 1. Prevention */}
        <span
          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border font-bold ${prevBadge}`}
        >
          {scoreboard.preventionStatus === 'BLOCKED' ? (
            <ShieldCheck className="w-3 h-3" />
          ) : (
            <ShieldAlert className="w-3 h-3" />
          )}
          <span>Prevention: {scoreboard.preventionStatus}</span>
        </span>

        {/* 2. Detection */}
        <span
          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border font-bold ${detBadge}`}
        >
          <Radio className="w-3 h-3" />
          <span>Detection: {scoreboard.detectionStatus}</span>
        </span>

        {/* 3. Validation Lifecycle */}
        <span
          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border font-bold ${lifeBadge}`}
        >
          {scoreboard.isGapClosed && <CheckCircle2 className="w-3 h-3 text-emerald-400" />}
          <span>Lifecycle: {scoreboard.lifecycleStage}</span>
        </span>
      </div>

      <button
        type="button"
        onClick={onExportTicket}
        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-cyber-panel border border-info/45 text-info hover:bg-info/15 text-[11px] font-bold light-pill"
        title="Download structured Markdown remediation ticket (.md)"
      >
        <FileDown className="w-3.5 h-3.5" />
        <span>Export Remediation Ticket</span>
      </button>
    </div>
  );
};
