import React from 'react';
import { Database, AlertTriangle, ShieldCheck, CheckCircle2 } from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';

export const QueryBuilderView: React.FC = () => {
  const { events, defenses } = useLabStore();

  // Find the query event from the event bus
  const queryEvent = events.find((e) => e.type === 'query') as
    | { type: 'query'; parts: { text: string; injected?: boolean }[] }
    | undefined;

  const hasInjectedParts = queryEvent?.parts.some((p) => p.injected);
  const isParameterized = !!defenses['param-queries'];
  const isInputValidated = !!defenses['input-validation'];

  return (
    <div className="h-full flex flex-col bg-cyber-canvas p-3 rounded-lg border border-cyber-border font-mono text-xs overflow-y-auto">
      {/* Header with Engine Badge */}
      <div className="flex items-center justify-between pb-2 mb-2.5 border-b border-cyber-border shrink-0">
        <div className="flex items-center gap-2 text-info font-bold text-[11px] uppercase tracking-wider">
          <Database className="w-3.5 h-3.5 text-info" />
          <span>Live SQL AST & Query Assembly</span>
        </div>
        <span className="text-[10px] px-2 py-0.5 rounded bg-info/10 border border-info/30 text-info">
          SQLite 3 (sql.js WASM)
        </span>
      </div>

      {queryEvent ? (
        <div className="space-y-3">
          {/* Query Assembly Box */}
          <div className="p-3 rounded-lg bg-cyber-panel border border-cyber-border leading-relaxed break-all font-mono text-xs shadow-inner">
            <span className="text-slate-500 mr-2 select-none">$SQL&gt;</span>
            {queryEvent.parts.map((part, idx) => (
              <span
                key={idx}
                className={
                  part.injected
                    ? 'bg-attacker/30 text-red-300 font-bold px-1.5 py-0.5 rounded border border-attacker/50 underline decoration-attacker decoration-2 inline-block mx-0.5 shadow-sm'
                    : 'text-slate-200'
                }
              >
                {part.text}
              </span>
            ))}
          </div>

          {/* AST Logic Interpretation Banner */}
          {hasInjectedParts ? (
            <div className="p-3 rounded-lg bg-attacker/10 border border-attacker/40 text-red-300 space-y-1.5">
              <div className="flex items-center gap-2 font-bold text-xs text-attacker">
                <AlertTriangle className="w-4 h-4 text-attacker shrink-0" />
                <span>Abstract Syntax Tree (AST) Mutated</span>
              </div>
              <p className="text-[11px] leading-relaxed text-red-200">
                Injected quotes prematurely terminated the SQL string literal. The following comment delimiter (<code className="bg-black/40 px-1 py-0.5 rounded">--</code>) instructed the database parser to truncate the remainder of the query, bypassing the password verification clause completely.
              </p>
            </div>
          ) : isParameterized ? (
            <div className="p-3 rounded-lg bg-defender/10 border border-defender/40 text-emerald-300 space-y-1.5">
              <div className="flex items-center gap-2 font-bold text-xs text-defender">
                <ShieldCheck className="w-4 h-4 text-defender shrink-0" />
                <span>Abstract Syntax Tree Protected (Prepared Statement)</span>
              </div>
              <p className="text-[11px] leading-relaxed text-emerald-200">
                The database compiled the query structure before input was bound. User-supplied characters (such as quotes and comments) are treated strictly as literal data strings, preventing any modification to the query execution plan.
              </p>
            </div>
          ) : isInputValidated ? (
            <div className="p-3 rounded-lg bg-defender/10 border border-defender/40 text-emerald-300 space-y-1.5">
              <div className="flex items-center gap-2 font-bold text-xs text-defender">
                <CheckCircle2 className="w-4 h-4 text-defender shrink-0" />
                <span>Query Filtered by Input Validation</span>
              </div>
              <p className="text-[11px] leading-relaxed text-emerald-200">
                The request was rejected before reaching the database engine because it contained characters outside the alphanumeric allowlist.
              </p>
            </div>
          ) : null}

          {/* Token Breakdown Legend */}
          <div className="p-2.5 rounded-lg bg-cyber-panel/60 border border-cyber-border text-[11px] space-y-1.5 text-slate-400">
            <div className="font-semibold text-slate-300 text-xs">Token Breakdown Legend:</div>
            <div className="grid grid-cols-2 gap-2 font-mono text-[10px]">
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded bg-slate-300" />
                <span>Base SQL Command Template</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded bg-attacker" />
                <span>Injected SQL Syntax Token</span>
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="h-40 flex flex-col items-center justify-center text-slate-500 text-xs text-center space-y-2">
          <Database className="w-6 h-6 text-slate-600" />
          <span>Execute an attack payload to observe real-time query AST assembly.</span>
        </div>
      )}
    </div>
  );
};
