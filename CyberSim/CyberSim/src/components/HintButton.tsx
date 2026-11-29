import React, { useState } from 'react';
import { Lightbulb, ChevronRight, CheckCircle2 } from 'lucide-react';

interface HintButtonProps {
  hints: string[];
}

export const HintButton: React.FC<HintButtonProps> = ({ hints }) => {
  const [revealedCount, setRevealedCount] = useState(0);

  if (!hints || hints.length === 0) return null;

  const total = hints.length;
  const hasMore = revealedCount < total;

  const handleRevealNext = () => {
    if (hasMore) {
      setRevealedCount((prev) => prev + 1);
    }
  };

  return (
    <div className="space-y-2 mt-4 pt-3 border-t border-cyber-border">
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
          <Lightbulb className="w-3.5 h-3.5 text-suspicious" />
          <span>Progressive Hints</span>
          <span className="font-mono text-[11px] text-slate-400">({revealedCount}/{total})</span>
        </span>

        {hasMore ? (
          <button
            onClick={handleRevealNext}
            className="text-[11px] font-semibold text-info hover:text-cyan-300 px-2.5 py-1 rounded-md bg-info/10 border border-info/30 flex items-center gap-1 transition-all hover:bg-info/20 shadow-sm"
          >
            <span>Reveal Hint {revealedCount + 1} of {total}</span>
            <ChevronRight className="w-3 h-3" />
          </button>
        ) : (
          <span className="text-[10px] font-mono text-emerald-400 flex items-center gap-1">
            <CheckCircle2 className="w-3 h-3" />
            <span>All hints revealed</span>
          </span>
        )}
      </div>

      <div className="space-y-1.5">
        {hints.slice(0, revealedCount).map((hint, idx) => (
          <div
            key={idx}
            className="p-2.5 rounded-lg bg-cyber-card/90 border border-suspicious/40 text-xs text-slate-200 animate-in fade-in slide-in-from-top-1 shadow-sm"
          >
            <div className="flex items-start gap-2">
              <span className="font-mono text-suspicious font-bold shrink-0">
                Hint {idx + 1}:
              </span>
              <span className="leading-relaxed">{hint}</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
