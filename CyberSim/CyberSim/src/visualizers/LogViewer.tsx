import React from 'react';
import { FileText } from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';

export const LogViewer: React.FC = () => {
  const { simulationResult } = useLabStore();
  const logs = simulationResult?.logs || [
    '[SYSTEM] Simulator ready. Waiting for input...',
  ];

  return (
    <div className="h-full flex flex-col bg-cyber-canvas p-3 rounded-lg border border-cyber-border font-mono text-xs overflow-auto">
      <div className="flex items-center gap-2 pb-2 mb-2 border-b border-cyber-border text-info font-bold text-[11px] uppercase tracking-wider">
        <FileText className="w-3.5 h-3.5 text-info" />
        <span>Console & Event Logs</span>
      </div>

      <div className="flex-1 space-y-1 font-mono text-[11px] overflow-y-auto pr-1">
        {logs.map((log, idx) => {
          let color = 'text-slate-300';
          if (log.includes('[ALERT]') || log.includes('[SUCCESS]')) color = 'text-red-400 font-bold';
          if (log.includes('[DEFENSE]')) color = 'text-emerald-400 font-bold';
          if (log.includes('[WARN]')) color = 'text-amber-400';
          if (log.includes('[INFO]')) color = 'text-cyan-400';

          return (
            <div key={idx} className={`${color} leading-snug`}>
              {log}
            </div>
          );
        })}
      </div>
    </div>
  );
};
