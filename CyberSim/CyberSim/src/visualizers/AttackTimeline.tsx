import React from 'react';
import { Radio, ArrowRight, ShieldCheck, Skull } from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';

export const AttackTimeline: React.FC = () => {
  const { events, currentEventIndex } = useLabStore();

  return (
    <div className="h-full flex flex-col bg-cyber-canvas p-3 rounded-lg border border-cyber-border font-mono text-xs overflow-auto">
      <div className="flex items-center gap-2 pb-2 mb-2 border-b border-cyber-border text-info font-bold text-[11px] uppercase tracking-wider">
        <Radio className="w-3.5 h-3.5 text-info" />
        <span>Execution Timeline ({events.length} Events)</span>
      </div>

      <div className="flex-1 space-y-2 overflow-y-auto pr-1">
        {events.length === 0 ? (
          <div className="h-32 flex items-center justify-center text-slate-500 text-xs">
            No events recorded yet. Run simulation to stream timeline.
          </div>
        ) : (
          events.map((evt, idx) => {
            const isCurrent = idx === currentEventIndex;

            return (
              <div
                key={idx}
                className={`p-2 rounded-lg border flex items-start gap-2.5 transition-all ${
                  isCurrent
                    ? 'bg-info/10 border-info text-cyan-200 shadow-sm'
                    : 'bg-cyber-panel/60 border-cyber-border text-slate-400'
                }`}
              >
                <div className="mt-0.5 shrink-0">
                  {evt.type === 'packet' && (
                    <ArrowRight className={`w-3.5 h-3.5 ${evt.malicious ? 'text-attacker' : 'text-info'}`} />
                  )}
                  {evt.type === 'node-state' && (
                    evt.state === 'compromised' ? (
                      <Skull className="w-3.5 h-3.5 text-attacker" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5 text-defender" />
                    )
                  )}
                  {evt.type === 'query' && <span className="text-info font-bold text-[10px]">SQL</span>}
                  {evt.type === 'log' && <span className="text-slate-400 font-bold text-[10px]">LOG</span>}
                  {evt.type === 'metric' && <span className="text-suspicious font-bold text-[10px]">MET</span>}
                </div>

                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between text-[10px] text-slate-500">
                    <span className="uppercase font-bold">{evt.type}</span>
                    <span>T+{evt.t}s</span>
                  </div>

                  <div className="text-[11px] text-slate-200 truncate mt-0.5">
                    {evt.type === 'packet' && `${evt.from} ➔ ${evt.to} ${evt.label ? `[${evt.label}]` : ''}`}
                    {evt.type === 'node-state' && `Node ${evt.node}: State changed to ${evt.state.toUpperCase()}`}
                    {evt.type === 'query' && 'Dynamic SQL Query assembled'}
                    {evt.type === 'log' && evt.message}
                    {evt.type === 'metric' && `${evt.name}: ${evt.value}`}
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
