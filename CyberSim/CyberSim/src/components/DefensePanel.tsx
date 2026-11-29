import React from 'react';
import { ShieldCheck, ToggleLeft, ToggleRight, Sparkles } from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';

export const DefensePanel: React.FC = () => {
  const { currentScenario, defenses, toggleDefense } = useLabStore();

  if (!currentScenario || !currentScenario.defenses || currentScenario.defenses.length === 0) {
    return (
      <div className="h-full flex items-center justify-center p-4 text-xs text-slate-500 bg-cyber-panel border border-cyber-border rounded-xl">
        No active defenses available for this lab.
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col bg-cyber-panel border border-cyber-border rounded-xl p-3.5 overflow-hidden">
      <div className="flex items-center justify-between mb-2.5 pb-2 border-b border-cyber-border shrink-0">
        <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-defender">
          <ShieldCheck className="w-3.5 h-3.5 text-defender" />
          <span>Defense Controls</span>
        </div>
        <span className="text-[10px] text-slate-400 font-mono">
          {Object.values(defenses).filter(Boolean).length}/{currentScenario.defenses.length} Active
        </span>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto space-y-2 pr-1">
        {currentScenario.defenses.map((def) => {
          const isActive = !!defenses[def.id];

          return (
            <div
              key={def.id}
              onClick={() => toggleDefense(def.id)}
              className={`p-2.5 rounded-lg border cursor-pointer transition-all ${
                isActive
                  ? 'bg-defender/10 border-defender/40 shadow-sm'
                  : 'bg-cyber-card/60 border-cyber-border hover:border-slate-600'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className={`text-xs font-semibold ${isActive ? 'text-defender' : 'text-slate-300'}`}>
                  {def.name}
                </span>
                <button
                  type="button"
                  className={`text-lg transition-transform ${isActive ? 'text-defender scale-110' : 'text-slate-500'}`}
                >
                  {isActive ? <ToggleRight className="w-6 h-6 fill-defender/20" /> : <ToggleLeft className="w-6 h-6" />}
                </button>
              </div>

              <p className="text-[11px] text-slate-400 mt-1 leading-normal">
                {def.description}
              </p>

              {isActive && (
                <div className="mt-1.5 pt-1.5 border-t border-defender/20 flex items-center gap-1.5 text-[10px] text-defender">
                  <Sparkles className="w-3 h-3" />
                  <span>{def.effect}</span>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
